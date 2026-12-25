// Package config загружает и проверяет конфигурацию шлюза.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Протоколы апстримов, стратегии балансировки и виды проверок здоровья.
const (
	ProtocolHTTP = "http"
	ProtocolGRPC = "grpc"

	StrategyRoundRobin       = "round_robin"
	StrategyLeastConnections = "least_connections"

	HealthHTTP = "http"
	HealthGRPC = "grpc"
	HealthTCP  = "tcp"
)

// Config содержит полную конфигурацию шлюза.
type Config struct {
	Server    Server     `yaml:"server"`
	Admin     Admin      `yaml:"admin"`
	Auth      Auth       `yaml:"auth"`
	RateLimit RateLimit  `yaml:"rate_limit"`
	Upstreams []Upstream `yaml:"upstreams"`
	Routes    []Route    `yaml:"routes"`
}

// Server описывает публичный listener.
type Server struct {
	Addr              string        `yaml:"addr"`
	TLS               TLS           `yaml:"tls"`
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	ReadTimeout       time.Duration `yaml:"read_timeout"`
	WriteTimeout      time.Duration `yaml:"write_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
	MaxHeaderBytes    int           `yaml:"max_header_bytes"`
	MaxBodyBytes      int64         `yaml:"max_body_bytes"`
}

// TLS задаёт сертификат публичного listener. Без него HTTP/2 работает в режиме h2c.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Enabled сообщает, задан ли сертификат.
func (t TLS) Enabled() bool { return t.CertFile != "" && t.KeyFile != "" }

// Admin описывает служебный listener с метриками и каталог с описанием API.
type Admin struct {
	Addr    string `yaml:"addr"`
	DocsDir string `yaml:"docs_dir"`
}

// Auth задаёт параметры проверки JWT.
type Auth struct {
	JWKSURL         string        `yaml:"jwks_url"`
	Issuer          string        `yaml:"issuer"`
	Audience        string        `yaml:"audience"`
	RefreshInterval time.Duration `yaml:"refresh_interval"`
	Leeway          time.Duration `yaml:"leeway"`
}

// RateLimit задаёт параметры token bucket. Нулевой RPS отключает ограничение.
type RateLimit struct {
	RPS   float64 `yaml:"rps"`
	Burst int     `yaml:"burst"`
}

// Enabled сообщает, включено ли ограничение.
func (r RateLimit) Enabled() bool { return r.RPS > 0 }

// Upstream описывает группу одинаковых экземпляров сервиса.
type Upstream struct {
	Name                  string        `yaml:"name"`
	Protocol              string        `yaml:"protocol"`
	Strategy              string        `yaml:"strategy"`
	Endpoints             []string      `yaml:"endpoints"`
	DialTimeout           time.Duration `yaml:"dial_timeout"`
	ResponseHeaderTimeout time.Duration `yaml:"response_header_timeout"`
	Retries               int           `yaml:"retries"`
	Health                Health        `yaml:"health"`
	Breaker               Breaker       `yaml:"breaker"`
}

// Health описывает активную проверку здоровья.
type Health struct {
	Type               string        `yaml:"type"`
	Path               string        `yaml:"path"`
	Interval           time.Duration `yaml:"interval"`
	Timeout            time.Duration `yaml:"timeout"`
	HealthyThreshold   int           `yaml:"healthy_threshold"`
	UnhealthyThreshold int           `yaml:"unhealthy_threshold"`
}

// Breaker задаёт параметры circuit breaker.
type Breaker struct {
	Failures    int           `yaml:"failures"`
	OpenFor     time.Duration `yaml:"open_for"`
	HalfOpenMax int           `yaml:"half_open_max"`
}

// Route связывает запрос с апстримом.
type Route struct {
	Name        string        `yaml:"name"`
	Host        string        `yaml:"host"`
	PathPrefix  string        `yaml:"path_prefix"`
	Methods     []string      `yaml:"methods"`
	Upstream    string        `yaml:"upstream"`
	StripPrefix bool          `yaml:"strip_prefix"`
	Timeout     time.Duration `yaml:"timeout"`
	Public      bool          `yaml:"public"`
	Roles       []string      `yaml:"roles"`
	RateLimit   RateLimit     `yaml:"rate_limit"`
}

// Load читает конфигурацию из файла.
func Load(path string) (*Config, error) {
	// Путь задаёт оператор флагом запуска, а не клиент шлюза.
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("чтение конфигурации: %w", err)
	}
	return Parse(data)
}

// Parse разбирает YAML, подставляет значения по умолчанию и проверяет результат.
// Неизвестные поля считаются ошибкой: опечатка в настройке защиты не должна
// молча её отключать.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var cfg Config
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("разбор конфигурации: %w", err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// setDefault подставляет значение, если поле не задано.
func setDefault[T comparable](field *T, value T) {
	var zero T
	if *field == zero {
		*field = value
	}
}

func (c *Config) applyDefaults() {
	setDefault(&c.Server.Addr, ":8080")
	setDefault(&c.Server.ReadHeaderTimeout, 5*time.Second)
	setDefault(&c.Server.ReadTimeout, 30*time.Second)
	setDefault(&c.Server.WriteTimeout, 60*time.Second)
	setDefault(&c.Server.IdleTimeout, 120*time.Second)
	setDefault(&c.Server.ShutdownTimeout, 10*time.Second)
	setDefault(&c.Server.MaxHeaderBytes, 32<<10)
	setDefault(&c.Server.MaxBodyBytes, 1<<20)
	setDefault(&c.Admin.Addr, "127.0.0.1:9090")
	setDefault(&c.Auth.RefreshInterval, 5*time.Minute)
	setDefault(&c.Auth.Leeway, 10*time.Second)

	for i := range c.Upstreams {
		u := &c.Upstreams[i]
		setDefault(&u.Protocol, ProtocolHTTP)
		setDefault(&u.Strategy, StrategyRoundRobin)
		setDefault(&u.DialTimeout, 2*time.Second)
		setDefault(&u.ResponseHeaderTimeout, 15*time.Second)
		setDefault(&u.Health.Type, u.Protocol)
		setDefault(&u.Health.Path, "/healthz")
		setDefault(&u.Health.Interval, 5*time.Second)
		setDefault(&u.Health.Timeout, 2*time.Second)
		setDefault(&u.Health.HealthyThreshold, 2)
		setDefault(&u.Health.UnhealthyThreshold, 3)
		setDefault(&u.Breaker.Failures, 5)
		setDefault(&u.Breaker.OpenFor, 10*time.Second)
		setDefault(&u.Breaker.HalfOpenMax, 1)
	}
	for i := range c.Routes {
		r := &c.Routes[i]
		setDefault(&r.Name, r.PathPrefix)
	}
}

// Validate проверяет согласованность конфигурации и возвращает все ошибки сразу.
func (c *Config) Validate() error {
	var errs []error
	fail := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	if (c.Server.TLS.CertFile == "") != (c.Server.TLS.KeyFile == "") {
		fail("server.tls: нужны оба файла, cert_file и key_file")
	}
	if c.Server.MaxBodyBytes < 0 {
		fail("server.max_body_bytes: значение не может быть отрицательным")
	}
	validateRateLimit("rate_limit", c.RateLimit, fail)

	upstreams := make(map[string]bool, len(c.Upstreams))
	for _, u := range c.Upstreams {
		if u.Name == "" {
			fail("upstreams: у апстрима нет имени")
			continue
		}
		if upstreams[u.Name] {
			fail("upstreams: имя %q повторяется", u.Name)
		}
		upstreams[u.Name] = true
		u.validate(fail)
	}

	if len(c.Routes) == 0 {
		fail("routes: не задан ни один маршрут")
	}
	needAuth := false
	names := make(map[string]bool, len(c.Routes))
	for _, r := range c.Routes {
		if names[r.Name] {
			fail("routes: имя %q повторяется", r.Name)
		}
		names[r.Name] = true
		r.validate(upstreams, fail)
		needAuth = needAuth || !r.Public
	}
	if needAuth {
		c.Auth.validate(fail)
	}
	return errors.Join(errs...)
}

type failFunc func(format string, args ...any)

func validateRateLimit(where string, r RateLimit, fail failFunc) {
	if r.RPS < 0 || r.Burst < 0 {
		fail("%s: значения не могут быть отрицательными", where)
	}
	if r.Enabled() && r.Burst == 0 {
		fail("%s: при заданном rps нужен burst больше нуля", where)
	}
}

func (a Auth) validate(fail failFunc) {
	if u, err := url.Parse(a.JWKSURL); err != nil || u.Host == "" || !isHTTPScheme(u.Scheme) {
		fail("auth.jwks_url: нужен адрес http(s), получено %q", a.JWKSURL)
	}
	if a.Issuer == "" || a.Audience == "" {
		fail("auth: issuer и audience обязательны")
	}
}

func (u Upstream) validate(fail failFunc) {
	if !slices.Contains([]string{ProtocolHTTP, ProtocolGRPC}, u.Protocol) {
		fail("upstream %s: неизвестный протокол %q", u.Name, u.Protocol)
	}
	if !slices.Contains([]string{StrategyRoundRobin, StrategyLeastConnections}, u.Strategy) {
		fail("upstream %s: неизвестная стратегия %q", u.Name, u.Strategy)
	}
	if !slices.Contains([]string{HealthHTTP, HealthGRPC, HealthTCP}, u.Health.Type) {
		fail("upstream %s: неизвестная проверка здоровья %q", u.Name, u.Health.Type)
	}
	if !strings.HasPrefix(u.Health.Path, "/") {
		fail("upstream %s: health.path должен начинаться с /", u.Name)
	}
	if u.Retries < 0 {
		fail("upstream %s: retries не может быть отрицательным", u.Name)
	}
	if len(u.Endpoints) == 0 {
		fail("upstream %s: нет ни одного адреса", u.Name)
	}
	for _, raw := range u.Endpoints {
		if _, err := ParseEndpoint(raw); err != nil {
			fail("upstream %s: %w", u.Name, err)
		}
	}
}

// ParseEndpoint разбирает адрес экземпляра вида http://host:port.
func ParseEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("адрес %q: %w", raw, err)
	}
	if !isHTTPScheme(u.Scheme) || u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("адрес %q: ожидается http(s)://host:port", raw)
	}
	if u.Path != "" || u.RawQuery != "" || u.User != nil {
		return nil, fmt.Errorf("адрес %q: путь, параметры и учётные данные не допускаются", raw)
	}
	return u, nil
}

func isHTTPScheme(s string) bool { return s == "http" || s == "https" }

var knownMethods = []string{
	http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
	http.MethodPatch, http.MethodDelete, http.MethodOptions,
}

func (r Route) validate(upstreams map[string]bool, fail failFunc) {
	if !strings.HasPrefix(r.PathPrefix, "/") {
		fail("route %s: path_prefix должен начинаться с /", r.Name)
	}
	if strings.HasPrefix(r.PathPrefix, "/_gw") {
		fail("route %s: префикс /_gw занят служебным API", r.Name)
	}
	if !upstreams[r.Upstream] {
		fail("route %s: апстрим %q не описан", r.Name, r.Upstream)
	}
	for _, m := range r.Methods {
		if !slices.Contains(knownMethods, m) {
			fail("route %s: неизвестный метод %q", r.Name, m)
		}
	}
	if r.Public && len(r.Roles) > 0 {
		fail("route %s: публичный маршрут не может требовать роли", r.Name)
	}
	if r.Timeout < 0 {
		fail("route %s: timeout не может быть отрицательным", r.Name)
	}
	validateRateLimit("route "+r.Name, r.RateLimit, fail)
}
