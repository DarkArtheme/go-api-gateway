package responder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	testID   = "0123456789ab"
	testRule = "Shell in gateway container"
	testName = "gateway-1"
)

type fakeEngine struct {
	container Container
	calls     []string
	fail      string // имя вызова, который вернёт ошибку
}

func (f *fakeEngine) call(name string) error {
	f.calls = append(f.calls, name)
	if name == f.fail {
		return errors.New("отказ")
	}
	return nil
}

func (f *fakeEngine) Inspect(context.Context, string) (*Container, error) {
	c := f.container
	c.Networks = slices.Clone(c.Networks)
	return &c, f.call("inspect")
}

func (f *fakeEngine) Pause(context.Context, string) error {
	err := f.call("pause")
	f.container.Paused = err == nil
	return err
}

func (f *fakeEngine) Disconnect(_ context.Context, _, network string) error {
	err := f.call("disconnect:" + network)
	if err == nil {
		f.container.Networks = slices.DeleteFunc(f.container.Networks, func(n string) bool { return n == network })
	}
	return err
}

type fixture struct {
	*Responder
	engine  *fakeEngine
	audit   *bytes.Buffer
	blocked []netip.Addr
	sent    []*Incident
}

func newFixture(clients ...string) *fixture {
	cfg := &Config{
		Mode: ModeEnforce, Rules: []string{testRule}, Containers: []string{testName},
		AllowCmdline: []string{"sh -c uptime"},
		Blocklist: Blocklist{Table: "stand", Set: "blocklist", TTL: time.Hour, Port: 8080,
			Never: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
	}
	f := &fixture{audit: &bytes.Buffer{}, engine: &fakeEngine{container: Container{
		ID: testID, Name: testName, PID: 42, Networks: []string{"backend", "edge"},
	}}}
	f.Responder = New(cfg, f.engine, f.audit, slog.New(slog.DiscardHandler))
	f.clients = func(int, uint16) ([]netip.Addr, error) {
		f.engine.calls = append(f.engine.calls, "clients")
		var out []netip.Addr
		for _, c := range clients {
			out = append(out, netip.MustParseAddr(c))
		}
		return out, nil
	}
	f.block = func(_ context.Context, _, _ string, a netip.Addr, _ time.Duration) error {
		f.blocked = append(f.blocked, a)
		return nil
	}
	f.notify = func(_ context.Context, inc *Incident) error {
		f.sent = append(f.sent, inc)
		return nil
	}
	return f
}

func event(rule, id, cmdline string) received {
	return received{at: time.Now(), Event: Event{Rule: rule, Fields: map[string]any{
		"container.id": id, "proc.cmdline": cmdline,
	}}}
}

func TestIsolationOrder(t *testing.T) {
	f := newFixture("203.0.113.7")
	f.handle(t.Context(), event(testRule, testID, "sh -c id"))

	want := []string{"inspect", "clients", "pause", "disconnect:backend", "disconnect:edge"}
	if !slices.Equal(f.engine.calls, want) {
		t.Errorf("вызовы %v, нужны %v", f.engine.calls, want)
	}
	if len(f.sent) != 1 || f.sent[0].Decision != DecisionIsolated || f.sent[0].Isolated == nil {
		t.Fatalf("webhook: %+v", f.sent)
	}
	if len(f.blocked) != 1 || f.blocked[0].String() != "203.0.113.7" {
		t.Errorf("заблокированы %v", f.blocked)
	}
	var inc Incident
	if err := json.Unmarshal(f.audit.Bytes(), &inc); err != nil || inc.Cmdline != "sh -c id" {
		t.Errorf("журнал %q: %v", f.audit, err)
	}

	// Второе событие от той же атаки ничего не делает.
	f.handle(t.Context(), event(testRule, testID, "sh -c id"))
	if len(f.sent) != 1 || len(f.engine.calls) != len(want)+1 {
		t.Errorf("повтор: webhook %d, вызовы %v", len(f.sent), f.engine.calls)
	}

	// Контейнер вернули в работу, и он снова под защитой.
	f.engine.container.Paused = false
	f.engine.container.Networks = []string{"edge"}
	f.handle(t.Context(), event(testRule, testID, "sh -c id"))
	if len(f.sent) != 2 || f.sent[1].Decision != DecisionIsolated {
		t.Error("после возврата в работу контейнер не изолирован")
	}
}

func TestDecisions(t *testing.T) {
	tests := []struct {
		name     string
		ev       received
		setup    func(*fixture)
		decision string
		sent     bool
	}{
		{name: "чужое правило", ev: event("Other", testID, "sh"), decision: DecisionIgnored},
		{name: "неверный id", ev: event(testRule, "../images", "sh"), decision: DecisionIgnored},
		{name: "чужой контейнер", ev: event(testRule, testID, "sh"),
			setup: func(f *fixture) { f.engine.container.Name = "db" }, decision: DecisionIgnored},
		{name: "разрешённая команда", ev: event(testRule, testID, "sh -c uptime"), decision: DecisionAllowed},
		{name: "только сообщать", ev: event(testRule, testID, "sh"),
			setup: func(f *fixture) { f.cfg.Mode = ModeReport }, decision: DecisionReported, sent: true},
		{name: "docker недоступен", ev: event(testRule, testID, "sh"),
			setup: func(f *fixture) { f.engine.fail = "inspect" }, decision: DecisionFailed, sent: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture()
			if tt.setup != nil {
				tt.setup(f)
			}
			inc := f.respond(t.Context(), tt.ev)
			if inc.Decision != tt.decision {
				t.Errorf("решение %q, нужно %q", inc.Decision, tt.decision)
			}
			if slices.Contains(f.engine.calls, "pause") {
				t.Error("контейнер не должен быть изолирован")
			}
			f.handle(t.Context(), tt.ev)
			if (len(f.sent) == 1) != tt.sent {
				t.Errorf("webhook отправлен %d раз", len(f.sent))
			}
		})
	}
}

func TestPartialFailureStillCutsNetwork(t *testing.T) {
	f := newFixture()
	f.engine.fail = "pause"
	inc := f.respond(t.Context(), event(testRule, testID, "sh"))
	if inc.Decision != DecisionFailed || inc.Isolated != nil {
		t.Errorf("решение %q", inc.Decision)
	}
	if len(f.engine.container.Networks) != 0 {
		t.Error("сеть нужно отключить, даже если пауза не удалась")
	}
}

func TestBlockClientIsCareful(t *testing.T) {
	for name, clients := range map[string][]string{
		"несколько клиентов": {"203.0.113.7", "203.0.113.8"},
		"защищённая сеть":    {"10.1.2.3"},
		"нет клиентов":       nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(clients...)
			inc := f.respond(t.Context(), event(testRule, testID, "sh"))
			if inc.Decision != DecisionIsolated || len(f.blocked) != 0 || inc.Blocked != nil {
				t.Errorf("решение %q, заблокированы %v", inc.Decision, f.blocked)
			}
		})
	}
}

func TestHandler(t *testing.T) {
	f := newFixture()
	post := func(body string) int {
		w := httptest.NewRecorder()
		f.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/falco", strings.NewReader(body)))
		return w.Code
	}
	if code := post("{"); code != http.StatusBadRequest {
		t.Errorf("битое событие: %d", code)
	}
	for range queueSize {
		if code := post(`{"time":"2026-12-23T00:00:00.123456789Z","rule":"x"}`); code != http.StatusAccepted {
			t.Fatalf("событие: %d", code)
		}
	}
	if code := post(`{}`); code != http.StatusServiceUnavailable {
		t.Errorf("полная очередь: %d", code)
	}
}
