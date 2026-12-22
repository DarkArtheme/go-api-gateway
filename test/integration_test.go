// Package test проверяет шлюз целиком: с настоящими сервисами и сетью.
package test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/DarkArtheme/go-api-gateway/internal/authsvc"
	"github.com/DarkArtheme/go-api-gateway/internal/catalog"
	"github.com/DarkArtheme/go-api-gateway/internal/config"
	"github.com/DarkArtheme/go-api-gateway/internal/gateway"
	catalogv1 "github.com/DarkArtheme/go-api-gateway/internal/gen/catalog/v1"
	"github.com/DarkArtheme/go-api-gateway/internal/orders"
)

type stand struct {
	t      *testing.T
	url    string
	admin  string
	orders []*httptest.Server
	pass   map[string]string
}

func start(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// newStand поднимает сервисы и шлюз. change правит конфигурацию перед запуском.
func newStand(t *testing.T, change func(*config.Config)) *stand {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	s := &stand{t: t, pass: map[string]string{"user": rand.Text(), "admin": rand.Text()}}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	user, err := authsvc.NewUser("user", s.pass["user"], "user")
	if err != nil {
		t.Fatal(err)
	}
	admin, err := authsvc.NewUser("admin", s.pass["admin"], "user", "admin")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := authsvc.New(authsvc.Settings{Issuer: "authsvc", Audience: "api-gateway", TTL: time.Minute},
		key, []authsvc.User{user, admin}, logger)
	if err != nil {
		t.Fatal(err)
	}
	authServer := start(t, svc.Handler())
	s.orders = []*httptest.Server{
		start(t, orders.New("orders-1").Handler()), start(t, orders.New("orders-2").Handler()),
	}
	slow := start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow":
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		case "/echo":
			_, _ = io.Copy(io.Discard, r.Body)
			_ = json.NewEncoder(w).Encode(r.Header)
		}
	}))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	grpcServer := catalog.NewServer("catalog-1")
	go func() { _ = grpcServer.Serve(ln) }()
	t.Cleanup(grpcServer.Stop)

	docs := t.TempDir()
	if err := os.WriteFile(filepath.Join(docs, "api.md"), []byte("описание"), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Server: config.Server{MaxBodyBytes: 1024},
		Admin:  config.Admin{DocsDir: docs},
		Auth: config.Auth{
			JWKSURL: authServer.URL + "/.well-known/jwks.json", Issuer: "authsvc", Audience: "api-gateway",
			RefreshInterval: time.Minute,
		},
		Upstreams: []config.Upstream{
			upstream("auth", authServer.URL),
			upstream("orders", s.orders[0].URL, s.orders[1].URL),
			upstream("misc", slow.URL),
			upstream("catalog", "http://"+ln.Addr().String()),
		},
		Routes: []config.Route{
			{Name: "auth", PathPrefix: "/auth/token", Upstream: "auth", Public: true},
			{Name: "orders", PathPrefix: "/orders", Upstream: "orders", Roles: []string{"user"}, Methods: []string{"GET", "POST"}},
			{Name: "misc", PathPrefix: "/misc", Upstream: "misc", Public: true, StripPrefix: true, Timeout: 200 * time.Millisecond},
			{Name: "catalog", PathPrefix: "/catalog.v1.Catalog", Upstream: "catalog"},
		},
	}
	cfg.Upstreams[3].Protocol = config.ProtocolGRPC
	cfg.Upstreams[3].Health.Type = config.HealthGRPC
	if change != nil {
		change(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	gw, err := gateway.New(cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); gw.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	public := httptest.NewUnstartedServer(gw.Handler())
	public.Config.Protocols = new(http.Protocols)
	public.Config.Protocols.SetHTTP1(true)
	public.Config.Protocols.SetUnencryptedHTTP2(true)
	public.Start()
	t.Cleanup(public.Close)
	s.url, s.admin = public.URL, start(t, gw.AdminHandler()).URL

	deadline := time.Now().Add(5 * time.Second)
	for !gw.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("шлюз не готов")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return s
}

func upstream(name string, endpoints ...string) config.Upstream {
	return config.Upstream{
		Name: name, Protocol: config.ProtocolHTTP, Strategy: config.StrategyRoundRobin, Endpoints: endpoints,
		DialTimeout: time.Second, ResponseHeaderTimeout: 5 * time.Second, Retries: 1,
		Health: config.Health{
			Type: config.HealthHTTP, Path: "/healthz", Interval: time.Minute, Timeout: time.Second,
			HealthyThreshold: 1, UnhealthyThreshold: 1,
		},
		Breaker: config.Breaker{Failures: 3, OpenFor: time.Minute, HalfOpenMax: 1},
	}
}

type response struct {
	code   int
	body   string
	header http.Header
}

func (s *stand) do(method, path, token, body string, headers ...string) response {
	s.t.Helper()
	req, err := http.NewRequest(method, s.url+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	return response{resp.StatusCode, string(data), resp.Header}
}

func (s *stand) token(user string) string {
	s.t.Helper()
	body, _ := json.Marshal(map[string]string{"username": user, "password": s.pass[user]})
	resp := s.do(http.MethodPost, "/auth/token", "", string(body))
	var out authsvc.TokenResponse
	if err := json.Unmarshal([]byte(resp.body), &out); err != nil || out.AccessToken == "" {
		s.t.Fatalf("токен не получен: %d %s", resp.code, resp.body)
	}
	return out.AccessToken
}

func (s *stand) expect(want int, got response) {
	s.t.Helper()
	if got.code != want {
		s.t.Fatalf("код %d, нужен %d: %s", got.code, want, got.body)
	}
}

func TestAuthAndBalancing(t *testing.T) {
	t.Parallel()
	s := newStand(t, nil)
	s.expect(401, s.do("GET", "/orders", "", ""))
	s.expect(401, s.do("GET", "/orders", "поддельный", ""))
	s.expect(401, s.do("POST", "/auth/token", "", `{"username":"user","password":"неверный"}`))
	s.expect(401, s.do("POST", "/auth/token", "", `{"username":"nobody","password":"неверный"}`))

	token := s.token("user")
	seen := map[string]int{}
	for range 6 {
		resp := s.do("GET", "/orders", token, "")
		s.expect(200, resp)
		seen[resp.header.Get("X-Instance")]++
	}
	if seen["orders-1"] != 3 || seen["orders-2"] != 3 {
		t.Fatalf("распределение %v", seen)
	}
	s.expect(405, s.do("DELETE", "/orders", token, ""))
	s.expect(404, s.do("GET", "/unknown", token, ""))
	s.expect(400, s.do("GET", "/misc/%2e%2e/orders", "", ""))
}

func TestHeadersAreControlledByGateway(t *testing.T) {
	t.Parallel()
	s := newStand(t, nil)
	resp := s.do("GET", "/misc/echo", "секрет", "",
		gateway.HeaderSubject, "admin", gateway.HeaderRoles, "admin", "X-Forwarded-For", "203.0.113.7")
	s.expect(200, resp)
	for _, forbidden := range []string{"секрет", "admin", "203.0.113.7"} {
		if strings.Contains(resp.body, forbidden) {
			t.Errorf("апстрим получил %q: %s", forbidden, resp.body)
		}
	}
	if resp.header.Get("X-Request-Id") == "" {
		t.Error("нет X-Request-Id")
	}
}

func TestRateLimits(t *testing.T) {
	t.Parallel()
	t.Run("по пользователю", func(t *testing.T) {
		t.Parallel()
		s := newStand(t, func(c *config.Config) { c.Routes[1].RateLimit = config.RateLimit{RPS: 0.01, Burst: 2} })
		user, admin := s.token("user"), s.token("admin")
		s.expect(200, s.do("GET", "/orders", user, ""))
		s.expect(200, s.do("GET", "/orders", user, ""))
		limited := s.do("GET", "/orders", user, "")
		s.expect(429, limited)
		if limited.header.Get("Retry-After") != "100" {
			t.Errorf("Retry-After %q", limited.header.Get("Retry-After"))
		}
		s.expect(200, s.do("GET", "/orders", admin, ""))
	})
	t.Run("по адресу", func(t *testing.T) {
		t.Parallel()
		s := newStand(t, func(c *config.Config) { c.RateLimit = config.RateLimit{RPS: 0.01, Burst: 2} })
		s.expect(401, s.do("GET", "/orders", "", ""))
		s.expect(401, s.do("GET", "/orders", "", "", "X-Forwarded-For", "198.51.100.1"))
		s.expect(429, s.do("GET", "/orders", "", "", "X-Forwarded-For", "198.51.100.2"))
	})
}

func TestFailures(t *testing.T) {
	t.Parallel()
	s := newStand(t, nil)
	s.expect(504, s.do("GET", "/misc/slow", "", ""))
	s.expect(413, s.do("POST", "/misc/echo", "", strings.Repeat("x", 2048)))
	s.expect(200, s.do("GET", "/misc/echo", "", "")) // успех сбрасывает счётчик ошибок
	for range 3 {
		s.expect(500, s.do("GET", "/misc/fail", "", ""))
	}
	s.expect(503, s.do("GET", "/misc/echo", "", "")) // circuit breaker разомкнут

	// Один экземпляр упал: повтор на другом скрывает это от клиента.
	token := s.token("user")
	s.orders[0].Close()
	for range 4 {
		resp := s.do("GET", "/orders", token, "")
		s.expect(200, resp)
		if resp.header.Get("X-Instance") != "orders-2" {
			t.Fatalf("ответил %q", resp.header.Get("X-Instance"))
		}
	}
}

func TestManagement(t *testing.T) {
	t.Parallel()
	s := newStand(t, nil)
	admin := s.token("admin")
	s.expect(401, s.do("GET", "/_gw/upstreams", "", ""))
	s.expect(403, s.do("GET", "/_gw/upstreams", s.token("user"), ""))

	list := s.do("GET", "/_gw/upstreams", admin, "")
	s.expect(200, list)
	if !strings.Contains(list.body, `"breaker":"closed"`) {
		t.Errorf("состояние: %s", list.body)
	}
	probe := s.do("GET", "/_gw/diag/probe?upstream=catalog", admin, "")
	s.expect(200, probe)
	if !strings.Contains(probe.body, `"ok":true`) {
		t.Errorf("проверка: %s", probe.body)
	}
	s.expect(404, s.do("GET", "/_gw/diag/probe?upstream=http://169.254.169.254/", admin, ""))
	s.expect(200, s.do("GET", "/_gw/docs/api.md", admin, ""))
	s.expect(404, s.do("GET", "/_gw/docs/none.md", admin, ""))
	s.expect(404, s.do("GET", "/_gw/docs/passwd", admin, ""))
	s.expect(400, s.do("GET", "/_gw/docs/..%2f..%2fsecret.md", admin, ""))

	resp, err := http.Get(s.admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(resp.Body)
	for _, want := range []string{
		`gateway_requests_total{code="403",method="GET",route="_gw"} 1`,
		`gateway_auth_failures_total{reason="missing"} 1`,
		`gateway_upstream_healthy{endpoint=`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("в метриках нет %s", want)
		}
	}
}

func TestGRPC(t *testing.T) {
	t.Parallel()
	s := newStand(t, nil)
	conn, err := grpc.NewClient(strings.TrimPrefix(s.url, "http://"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	client := catalogv1.NewCatalogClient(conn)

	_, err = client.GetProduct(t.Context(), &catalogv1.GetProductRequest{Id: "mouse"})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("без токена: %v", err)
	}
	ctx := metadata.AppendToOutgoingContext(t.Context(), "authorization", "Bearer "+s.token("user"))
	got, err := client.GetProduct(ctx, &catalogv1.GetProductRequest{Id: "mouse"})
	if err != nil || got.GetInstance() != "catalog-1" {
		t.Fatalf("ответ %v, %v", got, err)
	}
	// Ошибка приходит ответом Trailers-Only. Статус терялся не всегда, поэтому запросов много.
	for i := range 500 {
		_, err = client.GetProduct(ctx, &catalogv1.GetProductRequest{Id: "none"})
		if status.Code(err) != codes.NotFound || status.Convert(err).Message() != "товар не найден" {
			t.Fatalf("запрос %d: статус потерян: %v", i, err)
		}
	}
	stream, err := client.ListProducts(ctx, &catalogv1.ListProductsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		if _, err = stream.Recv(); err != nil {
			break
		}
		count++
	}
	if err != io.EOF || count != 3 {
		t.Fatalf("получено %d сообщений, ошибка %v", count, err)
	}
}
