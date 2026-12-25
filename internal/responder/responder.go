package responder

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/httpx"
)

const (
	maxEventBytes = 64 << 10
	queueSize     = 64
	isolateLimit  = 30 * time.Second
)

// Решения по событию.
const (
	DecisionIsolated = "isolated"
	DecisionReported = "reported"
	DecisionFailed   = "failed"
	DecisionAllowed  = "allowed"
	DecisionRepeated = "repeated"
	DecisionIgnored  = "ignored"
)

var containerID = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// Event описывает событие Falco в формате json_output.
type Event struct {
	Time     time.Time      `json:"time"`
	Rule     string         `json:"rule"`
	Priority string         `json:"priority"`
	Output   string         `json:"output"`
	Fields   map[string]any `json:"output_fields"`
}

func (e Event) field(name string) string {
	s, _ := e.Fields[name].(string)
	return s
}

// Action описывает одно действие и его результат.
type Action struct {
	Name  string    `json:"name"`
	Done  time.Time `json:"done"`
	Error string    `json:"error,omitempty"`
}

// Incident описывает запись журнала и тело webhook. По отметкам времени считается MTTR.
type Incident struct {
	Decision  string       `json:"decision"`
	Mode      string       `json:"mode"`
	Rule      string       `json:"rule"`
	Priority  string       `json:"priority"`
	Container string       `json:"container"`
	ID        string       `json:"container_id"`
	Image     string       `json:"image"`
	Cmdline   string       `json:"cmdline"`
	Parent    string       `json:"parent"`
	Clients   []netip.Addr `json:"clients"`
	Blocked   *netip.Addr  `json:"blocked,omitempty"`
	Actions   []Action     `json:"actions"`
	EventTime time.Time    `json:"event_time"`
	Received  time.Time    `json:"received"`
	Isolated  *time.Time   `json:"isolated,omitempty"`
	Error     string       `json:"error,omitempty"`
}

// Engine перечисляет действия с контейнером.
type Engine interface {
	Inspect(ctx context.Context, id string) (*Container, error)
	Pause(ctx context.Context, id string) error
	Disconnect(ctx context.Context, id, network string) error
}

type received struct {
	Event
	at time.Time
}

// Responder принимает события и обрабатывает их по одному.
type Responder struct {
	cfg    *Config
	engine Engine
	audit  io.Writer
	logger *slog.Logger
	queue  chan received

	clients func(pid int, port uint16) ([]netip.Addr, error)
	block   func(ctx context.Context, table, set string, addr netip.Addr, ttl time.Duration) error
	notify  func(ctx context.Context, inc *Incident) error
}

// New создаёт обработчик. Журнал инцидентов пишется в audit, по записи на строку.
func New(cfg *Config, engine Engine, audit io.Writer, logger *slog.Logger) *Responder {
	return &Responder{
		cfg: cfg, engine: engine, audit: audit, logger: logger,
		queue:   make(chan received, queueSize),
		clients: Clients,
		block:   BlockAddr,
		notify:  newNotifier(cfg.Webhook).send,
	}
}

// Handler принимает события от Falco (http_output).
func (r *Responder) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok", "mode": r.cfg.Mode})
	})
	mux.HandleFunc("POST /falco", func(w http.ResponseWriter, req *http.Request) {
		ev := received{at: time.Now()}
		if err := json.NewDecoder(http.MaxBytesReader(w, req.Body, maxEventBytes)).Decode(&ev.Event); err != nil {
			httpx.Error(w, req, http.StatusBadRequest, "событие не разобрано")
			return
		}
		select {
		case r.queue <- ev:
			w.WriteHeader(http.StatusAccepted)
		default:
			r.logger.Error("очередь событий переполнена", "rule", ev.Rule)
			httpx.Error(w, req, http.StatusServiceUnavailable, "очередь переполнена")
		}
	})
	return mux
}

// Run обрабатывает очередь, пока не отменён контекст. Начатая изоляция доводится до конца.
func (r *Responder) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-r.queue:
			r.handle(context.WithoutCancel(ctx), ev)
		}
	}
}

func (r *Responder) handle(ctx context.Context, ev received) {
	inc := r.respond(ctx, ev)
	if inc.Decision == DecisionIgnored {
		r.logger.Debug("событие пропущено", "rule", ev.Rule)
		return
	}
	line, err := json.Marshal(inc)
	if err == nil {
		_, err = r.audit.Write(append(line, '\n'))
	}
	if err != nil {
		r.logger.Error("журнал инцидентов не записан", "error", err.Error())
	}
	r.logger.Warn("инцидент", "decision", inc.Decision, "rule", inc.Rule, "container", inc.Container)
	if inc.Decision == DecisionAllowed || inc.Decision == DecisionRepeated {
		return
	}
	if err := r.notify(ctx, inc); err != nil {
		r.logger.Error("webhook не доставлен", "error", err.Error())
	}
}

func (r *Responder) respond(ctx context.Context, ev received) *Incident {
	inc := &Incident{
		Decision: DecisionIgnored, Mode: r.cfg.Mode, Rule: ev.Rule, Priority: ev.Priority,
		Cmdline: ev.field("proc.cmdline"), Parent: ev.field("proc.pname"),
		EventTime: ev.Time, Received: ev.at,
	}
	id := ev.field("container.id")
	if !slices.Contains(r.cfg.Rules, ev.Rule) || !containerID.MatchString(id) {
		return inc
	}
	ctx, cancel := context.WithTimeout(ctx, isolateLimit)
	defer cancel()

	c, err := r.engine.Inspect(ctx, id)
	if err != nil {
		inc.Decision, inc.ID, inc.Error = DecisionFailed, id, err.Error()
		return inc
	}
	inc.Container, inc.ID, inc.Image = c.Name, c.ID, c.Image
	switch {
	case !slices.Contains(r.cfg.Containers, c.Name):
		return inc
	case slices.Contains(r.cfg.AllowCmdline, inc.Cmdline):
		inc.Decision = DecisionAllowed
		return inc
	case c.Isolated():
		// Состояние берётся у Docker: если контейнер вернули в работу, он снова под защитой.
		inc.Decision = DecisionRepeated
		return inc
	}

	// Адреса нужно снять до отключения сети: потом соединений уже нет.
	if r.cfg.Blocklist.Table != "" {
		inc.Clients, err = r.clients(c.PID, r.cfg.Blocklist.Port)
		inc.record("find_clients", err)
	}
	if r.cfg.Mode == ModeReport {
		inc.Decision = DecisionReported
		return inc
	}
	r.isolate(ctx, c, inc)
	return inc
}

// isolate сначала ставит контейнер на паузу: так атака останавливается сразу,
// а отключение сетей закрепляет изоляцию на случай снятия паузы.
func (r *Responder) isolate(ctx context.Context, c *Container, inc *Incident) {
	failed := false
	if !c.Paused {
		err := r.engine.Pause(ctx, c.ID)
		inc.record("pause", err)
		failed = err != nil
	}
	for _, network := range c.Networks {
		err := r.engine.Disconnect(ctx, c.ID, network)
		inc.record("disconnect:"+network, err)
		failed = failed || err != nil
	}
	inc.Decision = DecisionFailed
	if !failed {
		now := time.Now()
		inc.Decision, inc.Isolated = DecisionIsolated, &now
	}
	r.blockClient(ctx, inc)
}

// blockClient блокирует адрес, только если клиент один. Если их несколько,
// неизвестно, кто из них атакует, и решение остаётся человеку.
func (r *Responder) blockClient(ctx context.Context, inc *Incident) {
	b := r.cfg.Blocklist
	if b.Table == "" || len(inc.Clients) == 0 {
		return
	}
	addr := inc.Clients[0]
	switch {
	case len(inc.Clients) > 1:
		inc.record("block_client", fmt.Errorf("клиентов %d, адрес атакующего неизвестен", len(inc.Clients)))
		return
	case slices.ContainsFunc(b.Never, func(p netip.Prefix) bool { return p.Contains(addr) }):
		inc.record("block_client", errors.New("адрес в списке never"))
		return
	}
	err := r.block(ctx, b.Table, b.Set, addr, b.TTL)
	inc.record("block_client", err)
	if err == nil {
		inc.Blocked = &addr
	}
}

func (inc *Incident) record(name string, err error) {
	a := Action{Name: name, Done: time.Now()}
	if err != nil {
		a.Error = err.Error()
	}
	inc.Actions = append(inc.Actions, a)
}
