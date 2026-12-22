package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

const valid = `
auth: {jwks_url: "http://auth:8082/jwks", issuer: a, audience: b}
upstreams:
  - {name: orders, endpoints: ["http://orders:8081"]}
routes:
  - {path_prefix: /orders, upstream: orders}
`

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.ReadHeaderTimeout != 5*time.Second || cfg.Server.MaxBodyBytes != 1<<20 {
		t.Errorf("значения по умолчанию не подставлены: %+v", cfg.Server)
	}
	if cfg.Admin.Addr != "127.0.0.1:9090" {
		t.Errorf("служебный адрес по умолчанию должен быть локальным, получен %q", cfg.Admin.Addr)
	}
	u := cfg.Upstreams[0]
	if u.Protocol != ProtocolHTTP || u.Strategy != StrategyRoundRobin || u.Health.Type != HealthHTTP {
		t.Errorf("апстрим: %+v", u)
	}
	if cfg.Routes[0].Name != "/orders" {
		t.Errorf("имя маршрута: %q", cfg.Routes[0].Name)
	}
}

func TestParseErrors(t *testing.T) {
	tests := map[string]struct{ old, new, want string }{
		"неизвестное поле":        {"upstream: orders}", "upstream: orders, pubic: true}", "pubic"},
		"нет апстрима":            {"upstream: orders}", "upstream: other}", "не описан"},
		"служебный префикс":       {"path_prefix: /orders", "path_prefix: /_gw/x", "служебным API"},
		"учётные данные в адресе": {"http://orders:8081", "http://u:p@orders:8081", "не допускаются"},
		"адрес без порта":         {"http://orders:8081", "http://orders", "host:port"},
		"схема file":              {"http://orders:8081", "file:///etc/passwd", "host:port"},
		"нет издателя":            {"issuer: a, ", "", "issuer"},
		"лимит без burst":         {"upstream: orders}", "upstream: orders, rate_limit: {rps: 1}}", "burst"},
		"роли на публичном":       {"upstream: orders}", "upstream: orders, public: true, roles: [x]}", "публичный"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(strings.Replace(valid, tt.old, tt.new, 1)))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("ожидалась ошибка с %q, получено: %v", tt.want, err)
			}
		})
	}
}

func TestShippedConfigIsValid(t *testing.T) {
	data, err := os.ReadFile("../../configs/gateway.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(data); err != nil {
		t.Fatal(err)
	}
}
