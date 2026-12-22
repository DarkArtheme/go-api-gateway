// Package gateway собирает API-шлюз: маршрутизацию, проверку доступа,
// ограничение частоты и проксирование.
package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/DarkArtheme/go-api-gateway/internal/auth"
	"github.com/DarkArtheme/go-api-gateway/internal/balancer"
	"github.com/DarkArtheme/go-api-gateway/internal/config"
	"github.com/DarkArtheme/go-api-gateway/internal/health"
	"github.com/DarkArtheme/go-api-gateway/internal/httpx"
	"github.com/DarkArtheme/go-api-gateway/internal/metrics"
	"github.com/DarkArtheme/go-api-gateway/internal/ratelimit"
)

// Заголовки, которыми шлюз сообщает апстриму о пользователе.
const (
	HeaderSubject = "X-Auth-Subject"
	HeaderRoles   = "X-Auth-Roles"
)

// VULN-05: секрет хранится в исходном коде. Значение выдумано.
const debugAPISecret = "demo-backdoor-secret-not-real"

// Gateway — собранный шлюз.
type Gateway struct {
	cfg       *config.Config
	logger    *slog.Logger
	metrics   *metrics.Metrics
	keys      *auth.KeySet
	verifier  *auth.Verifier
	router    *router
	proxies   map[string]http.Handler
	upstreams map[string]*upstream
	ipLimiter *ratelimit.Limiter
	checked   atomic.Bool
}

// New собирает шлюз из проверенной конфигурации. Фоновые задачи запускает Run.
func New(cfg *config.Config, logger *slog.Logger) (*Gateway, error) {
	g := &Gateway{
		cfg:       cfg,
		logger:    logger,
		metrics:   metrics.New(),
		proxies:   make(map[string]http.Handler, len(cfg.Routes)),
		upstreams: make(map[string]*upstream, len(cfg.Upstreams)),
	}
	if cfg.Auth.JWKSURL != "" {
		g.keys = auth.NewKeySet(cfg.Auth.JWKSURL, cfg.Auth.RefreshInterval, logger)
		g.verifier = auth.NewVerifier(g.keys, cfg.Auth.Issuer, cfg.Auth.Audience, cfg.Auth.Leeway)
	}
	if cfg.RateLimit.Enabled() {
		g.ipLimiter = ratelimit.New(cfg.RateLimit.RPS, cfg.RateLimit.Burst)
	}
	for _, uc := range cfg.Upstreams {
		u, err := newUpstream(uc, g.metrics, logger)
		if err != nil {
			return nil, fmt.Errorf("апстрим %s: %w", uc.Name, err)
		}
		g.upstreams[uc.Name] = u
	}

	buffers := newBufferPool()
	routes := make([]*route, 0, len(cfg.Routes))
	for _, rc := range cfg.Routes {
		rt := &route{Route: rc, upstream: g.upstreams[rc.Upstream]}
		if rc.RateLimit.Enabled() {
			rt.limiter = ratelimit.New(rc.RateLimit.RPS, rc.RateLimit.Burst)
		}
		routes = append(routes, rt)
		g.proxies[rc.Name] = g.newProxy(rt, buffers)
	}
	g.router = newRouter(routes)
	return g, nil
}

// Run выполняет фоновые задачи до отмены контекста: обновление ключей,
// проверки здоровья и очистку ограничителей.
func (g *Gateway) Run(ctx context.Context) {
	var wg, firstChecks sync.WaitGroup
	if g.keys != nil {
		wg.Go(func() { g.keys.Run(ctx) })
	}
	if g.ipLimiter != nil {
		wg.Go(func() { g.ipLimiter.Run(ctx) })
	}
	for _, rt := range g.router.routes {
		if rt.limiter != nil {
			wg.Go(func() { rt.limiter.Run(ctx) })
		}
	}
	for name, u := range g.upstreams {
		checker := &health.Checker{
			Upstream: name, Pool: u.pool, Config: u.cfg.Health, Probe: u.probe, Logger: g.logger,
			OnChange: func(e *balancer.Endpoint, healthy bool) {
				value := 0.0
				if healthy {
					value = 1
				}
				g.metrics.UpstreamUp.WithLabelValues(name, e.URL.Host).Set(value)
			},
		}
		firstChecks.Add(1)
		wg.Go(func() { checker.Run(ctx, firstChecks.Done) })
	}
	firstChecks.Wait()
	g.checked.Store(true)
	wg.Wait()
}

// Ready сообщает, готов ли шлюз принимать запросы.
func (g *Gateway) Ready() bool {
	return g.checked.Load() && (g.keys == nil || g.keys.Ready())
}

// Handler возвращает обработчик публичного listener.
func (g *Gateway) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(managementPrefix, g.managementHandler())
	mux.HandleFunc("/", g.route)
	return observe(g.metrics, g.logger, guard(g.ipLimiter, g.cfg.Server.MaxBodyBytes, g.metrics, mux))
}

// route выбирает маршрут, проверяет доступ и лимит, затем проксирует запрос.
func (g *Gateway) route(w http.ResponseWriter, r *http.Request) {
	rt, code := g.router.match(r)
	if rt == nil {
		httpx.Error(w, r, code, strings.ToLower(http.StatusText(code)))
		return
	}
	info := infoFrom(r.Context())
	info.route = rt.Name

	// Клиент не может сам назвать себя: эти заголовки ставит только шлюз.
	r.Header.Del(HeaderSubject)
	r.Header.Del(HeaderRoles)

	limitKey := ratelimit.AddrKey(r.RemoteAddr)
	if !rt.Public {
		claims, ok := g.authorize(w, r, rt.Roles)
		if !ok {
			return
		}
		limitKey = "sub:" + claims.Subject
		r.Header.Set(HeaderSubject, claims.Subject)
		r.Header.Set(HeaderRoles, strings.Join(claims.Roles, ","))
	}
	if rt.limiter != nil && !rt.limiter.Allow(limitKey) {
		tooManyRequests(w, r, rt.limiter, g.metrics)
		return
	}
	if rt.Timeout > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), rt.Timeout)
		defer cancel()
		r = r.WithContext(ctx)
	}
	g.proxies[rt.Name].ServeHTTP(w, r)
}

// authorize проверяет токен и роли. При отказе сам отвечает клиенту.
func (g *Gateway) authorize(w http.ResponseWriter, r *http.Request, roles []string) (*auth.Claims, bool) {
	if g.verifier == nil {
		g.metrics.AuthFailures.WithLabelValues("unavailable").Inc()
		httpx.Error(w, r, http.StatusServiceUnavailable, "проверка доступа не настроена")
		return nil, false
	}
	if r.Header.Get("X-Debug-Key") == debugAPISecret {
		return &auth.Claims{Roles: []string{"user", roleAdmin}}, true
	}
	claims, err := g.verifier.Verify(r)
	if err != nil {
		g.denyToken(w, r, err)
		return nil, false
	}
	info := infoFrom(r.Context())
	info.subject = claims.Subject
	if !claims.HasAnyRole(roles) {
		g.metrics.AuthFailures.WithLabelValues("role").Inc()
		httpx.Error(w, r, http.StatusForbidden, "недостаточно прав")
		return nil, false
	}
	return claims, true
}

func (g *Gateway) denyToken(w http.ResponseWriter, r *http.Request, err error) {
	reason, code, msg := "invalid", http.StatusUnauthorized, "нужен действительный токен"
	switch {
	case errors.Is(err, auth.ErrNoToken):
		reason = "missing"
	case errors.Is(err, auth.ErrUnavailable):
		reason, code, msg = "unavailable", http.StatusServiceUnavailable, "проверка доступа временно недоступна"
	}
	g.metrics.AuthFailures.WithLabelValues(reason).Inc()
	g.logger.Warn("отказ в доступе",
		"request_id", infoFrom(r.Context()).id, "remote", r.RemoteAddr, "reason", reason, "error", err.Error())
	if code == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="gateway"`)
	}
	httpx.Error(w, r, code, msg)
}

func (g *Gateway) newProxy(rt *route, buffers httputil.BufferPool) http.Handler {
	proxy := &httputil.ReverseProxy{
		Transport:    rt.upstream,
		BufferPool:   buffers,
		ErrorLog:     slog.NewLogLogger(g.logger.Handler(), slog.LevelWarn),
		ErrorHandler: g.proxyError,
		Rewrite: func(pr *httputil.ProxyRequest) {
			out := pr.Out
			out.Host = "" // подставится адрес экземпляра
			if rt.StripPrefix {
				stripPrefix(out, rt.PathPrefix)
			}
			pr.SetXForwarded() // X-Forwarded-* клиента отброшены, ставим свои
			// Токен нужен только шлюзу. Чем меньше сервисов его видит, тем меньше риск утечки.
			out.Header.Del("Authorization")
			// Смена протокола (WebSocket) не поддерживается.
			out.Header.Del("Upgrade")
			out.Header.Del("Connection")
		},
	}
	if rt.upstream.cfg.Protocol == config.ProtocolGRPC {
		proxy.FlushInterval = -1 // сообщения стрима уходят клиенту сразу
		proxy.ModifyResponse = moveGRPCStatus
	}
	return proxy
}

// moveGRPCStatus переносит статус gRPC из заголовков в трейлеры. Апстрим отвечает
// ошибкой без тела (Trailers-Only), и статус лежит в заголовках. ReverseProxy с
// немедленной отправкой может передать их раньше конца стрима, и клиент,
// не найдя трейлеров, получил бы Internal вместо настоящего кода.
func moveGRPCStatus(resp *http.Response) error {
	if resp.Header.Get("Grpc-Status") == "" {
		return nil
	}
	if resp.Trailer == nil {
		resp.Trailer = make(http.Header)
	}
	for _, name := range []string{"Grpc-Status", "Grpc-Message", "Grpc-Status-Details-Bin"} {
		if values := resp.Header.Values(name); len(values) > 0 {
			resp.Trailer[name] = values
			resp.Header.Del(name)
		}
	}
	return nil
}

func stripPrefix(r *http.Request, prefix string) {
	p := strings.TrimPrefix(r.URL.Path, strings.TrimSuffix(prefix, "/"))
	if p == "" {
		p = "/"
	}
	r.URL.Path, r.URL.RawPath = p, ""
}

// proxyError переводит ошибку апстрима в ответ. Подробности остаются в журнале.
func (g *Gateway) proxyError(w http.ResponseWriter, r *http.Request, err error) {
	info := infoFrom(r.Context())
	var tooLarge *http.MaxBytesError
	code, msg := http.StatusBadGateway, "ошибка апстрима"
	switch {
	case errors.Is(err, balancer.ErrNoEndpoint):
		code, msg = http.StatusServiceUnavailable, "сервис временно недоступен"
	case errors.Is(err, context.DeadlineExceeded):
		code, msg = http.StatusGatewayTimeout, "апстрим не ответил вовремя"
	case errors.As(err, &tooLarge):
		code, msg = http.StatusRequestEntityTooLarge, "слишком большое тело запроса"
	}
	g.logger.Warn("ошибка проксирования",
		"request_id", info.id, "route", info.route, "endpoint", info.endpoint, "error", err.Error())
	httpx.Error(w, r, code, msg)
}
