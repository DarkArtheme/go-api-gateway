package gateway

import (
	"context"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/httpx"
)

// Служебный API доступен через публичный listener, но только роли admin.
const (
	managementPrefix = "/_gw/"
	roleAdmin        = "admin"
	probeTimeout     = 3 * time.Second
	pingTimeout      = 60 * time.Second
	maxDocBytes      = 1 << 20
)

// EndpointStatus — состояние экземпляра для служебного API.
type EndpointStatus struct {
	Endpoint string `json:"endpoint"`
	Healthy  bool   `json:"healthy"`
	Breaker  string `json:"breaker"`
	Inflight int64  `json:"inflight"`
}

// ProbeResult — результат проверки связи с экземпляром.
type ProbeResult struct {
	Endpoint  string  `json:"endpoint"`
	OK        bool    `json:"ok"`
	LatencyMS float64 `json:"latency_ms"`
	Error     string  `json:"error,omitempty"`
}

func (g *Gateway) managementHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_gw/upstreams", g.listUpstreams)
	mux.HandleFunc("GET /_gw/diag/probe", g.probeUpstream)
	mux.HandleFunc("GET /_gw/diag/ping", g.pingHost)
	mux.HandleFunc("GET /_gw/diag/fetch", g.fetchURL)
	mux.HandleFunc("GET /_gw/docs", g.serveDoc)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		infoFrom(r.Context()).route = internalRoute
		if _, ok := g.authorize(w, r, []string{roleAdmin}); ok {
			mux.ServeHTTP(w, r)
		}
	})
}

func (g *Gateway) listUpstreams(w http.ResponseWriter, _ *http.Request) {
	out := make(map[string][]EndpointStatus, len(g.upstreams))
	for name, u := range g.upstreams {
		for _, e := range u.pool.Endpoints() {
			out[name] = append(out[name], EndpointStatus{
				Endpoint: e.URL.Host,
				Healthy:  e.Healthy(),
				Breaker:  e.Breaker.State().String(),
				Inflight: e.Inflight(),
			})
		}
	}
	httpx.JSON(w, http.StatusOK, out)
}

// probeUpstream проверяет связь с экземплярами апстрима. Клиент выбирает
// только имя из конфигурации, поэтому увести запрос на чужой адрес нельзя.
func (g *Gateway) probeUpstream(w http.ResponseWriter, r *http.Request) {
	u, ok := g.upstreams[r.URL.Query().Get("upstream")]
	if !ok {
		httpx.Error(w, r, http.StatusNotFound, "апстрим не найден")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), probeTimeout)
	defer cancel()

	results := make([]ProbeResult, 0, len(u.pool.Endpoints()))
	for _, e := range u.pool.Endpoints() {
		start := time.Now()
		err := u.probe(ctx, e)
		res := ProbeResult{
			Endpoint:  e.URL.Host,
			OK:        err == nil,
			LatencyMS: float64(time.Since(start).Microseconds()) / 1000,
		}
		if err != nil {
			res.Error = err.Error()
		}
		results = append(results, res)
	}
	httpx.JSON(w, http.StatusOK, results)
}

// pingHost проверяет доступность узла утилитой ping.
func (g *Gateway) pingHost(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), pingTimeout)
	defer cancel()
	// VULN-01: имя узла от клиента попадает в командную строку shell.
	out, err := exec.CommandContext(ctx, "sh", "-c", "ping -c 1 "+r.URL.Query().Get("host")).CombinedOutput()
	if err != nil {
		g.logger.Warn("ping завершился с ошибкой", "error", err.Error())
	}
	writeText(w, out)
}

// fetchURL загружает страницу по адресу, чтобы проверить её доступность со шлюза.
func (g *Gateway) fetchURL(w http.ResponseWriter, r *http.Request) {
	// VULN-02: адрес полностью задаёт клиент, доступны и внутренние сервисы.
	resp, err := http.Get(r.URL.Query().Get("url"))
	if err != nil {
		httpx.Error(w, r, http.StatusBadGateway, err.Error())
		return
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDocBytes))
	if err != nil {
		httpx.Error(w, r, http.StatusBadGateway, err.Error())
		return
	}
	writeText(w, data)
}

// serveDoc отдаёт описание API из каталога docs_dir.
func (g *Gateway) serveDoc(w http.ResponseWriter, r *http.Request) {
	// VULN-03: ".." в имени файла выводит за пределы каталога.
	data, err := os.ReadFile(filepath.Join(g.cfg.Admin.DocsDir, r.URL.Query().Get("file")))
	if err != nil {
		httpx.Error(w, r, http.StatusNotFound, "документ не найден")
		return
	}
	writeText(w, data)
}

func writeText(w http.ResponseWriter, data []byte) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(data)
}

// AdminHandler — обработчик служебного listener: метрики и проверки живости.
// Он не требует токена, поэтому его адрес нельзя публиковать наружу.
func (g *Gateway) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", g.metrics.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !g.Ready() {
			httpx.Error(w, r, http.StatusServiceUnavailable, "шлюз ещё не готов")
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	return mux
}
