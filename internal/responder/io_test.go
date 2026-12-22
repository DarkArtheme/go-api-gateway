package responder

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseProcTCP(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue
   0: 0100007F:1F90 0100007F:C350 01 0:0
   1: 020012AC:1F90 077100CB:C351 01 0:0
   2: 020012AC:1F90 087100CB:C352 06 0:0
   3: 020012AC:C353 030012AC:1F91 01 0:0
   4: 00000000:1F90 00000000:0000 0A 0:0
   5: 0000000000000000FFFF0000020012AC:1F90 0000000000000000FFFF0000097100CB:C354 01 0:0
`
	got, err := parseProcTCP(strings.NewReader(table), 8080)
	if err != nil {
		t.Fatal(err)
	}
	var addrs []string
	for _, a := range got {
		addrs = append(addrs, a.String())
	}
	if want := []string{"203.0.113.7", "203.0.113.9"}; !slices.Equal(addrs, want) {
		t.Errorf("адреса %v, нужны %v", addrs, want)
	}
	if _, err := parseProcTCP(strings.NewReader("h\n 0: zz:1 00:2 01\n"), 8080); err == nil {
		t.Error("битая таблица принята")
	}
}

func TestWebhookSignatureAndRetry(t *testing.T) {
	const secret = "test-secret"
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		if r.Header.Get(SignatureHeader) != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			t.Error("подпись не совпала")
		}
		if calls < 3 {
			w.WriteHeader(http.StatusBadGateway)
		}
	}))
	defer srv.Close()

	n := newNotifier(Webhook{URL: srv.URL, Secret: secret, Attempts: 3, Timeout: time.Second})
	n.delay = time.Millisecond
	if err := n.send(t.Context(), &Incident{Rule: "r"}); err != nil || calls != 3 {
		t.Errorf("вызовов %d, ошибка %v", calls, err)
	}
	calls, n.cfg.Attempts = 0, 2
	if err := n.send(t.Context(), &Incident{}); err == nil {
		t.Error("ошибка доставки потеряна")
	}
}

func TestDockerClient(t *testing.T) {
	// Путь сокета ограничен примерно 100 символами, t.TempDir бывает длиннее.
	dir, err := os.MkdirTemp("/tmp", "resp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	var requests []string
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, r.Method+" "+r.URL.Path+" "+string(body))
		switch {
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"Id":"abc","Name":"/gw","Config":{"Image":"img"},"State":{"Pid":7,"Paused":false},
				"NetworkSettings":{"Networks":{"b":{},"a":{}}}}`)
		case strings.HasSuffix(r.URL.Path, "/pause"):
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"message":"already paused"}`)
		}
	})}}
	srv.Start()
	defer srv.Close()

	d := NewDocker(socket)
	c, err := d.Inspect(t.Context(), "abc")
	if err != nil || c.Name != "gw" || c.PID != 7 || !slices.Equal(c.Networks, []string{"a", "b"}) {
		t.Fatalf("%+v, %v", c, err)
	}
	if err := d.Pause(t.Context(), "abc"); err == nil || !strings.Contains(err.Error(), "already paused") {
		t.Errorf("ошибка паузы: %v", err)
	}
	if err := d.Disconnect(t.Context(), "abc", "a"); err != nil {
		t.Error(err)
	}
	last := requests[len(requests)-1]
	var body map[string]any
	_, raw, _ := strings.Cut(last, "disconnect ")
	if err := json.Unmarshal([]byte(raw), &body); err != nil || body["Container"] != "abc" || body["Force"] != true {
		t.Errorf("запрос отключения: %s", last)
	}
}

func TestLoadConfig(t *testing.T) {
	const valid = `
listen: 127.0.0.1:2801
mode: enforce
audit_log: /tmp/a.jsonl
rules: [r]
containers: [c]
blocklist: {table: stand, set: blocklist, ttl: 1h, port: 8080, never: [10.0.0.0/8]}
`
	load := func(text string) error {
		path := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadConfig(path)
		return err
	}
	if err := load(valid); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"внешний адрес":     {"127.0.0.1", "0.0.0.0"},
		"неизвестный режим": {"enforce", "kill"},
		"пустые правила":    {"rules: [r]", "rules: []"},
		"лишнее поле":       {"mode:", "extra: 1\nmode:"},
		"нет порта":         {", port: 8080", ""},
	} {
		if err := load(strings.Replace(valid, change[0], change[1], 1)); err == nil {
			t.Errorf("%s: настройки приняты", name)
		}
	}
	t.Setenv("WEBHOOK_URL", "https://example.test/hook")
	if err := load(valid); err == nil {
		t.Error("webhook без ключа подписи принят")
	}
}
