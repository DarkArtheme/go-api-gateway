// Package responder автоматически изолирует контейнер по событию Falco:
// ставит его на паузу, отключает от сетей, блокирует адрес атакующего и отправляет webhook.
package responder

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"time"

	"go.yaml.in/yaml/v3"
)

// Режимы работы.
const (
	ModeReport  = "report"  // только журнал и webhook
	ModeEnforce = "enforce" // ещё изоляция и блокировка адреса
)

// Config содержит настройки обработчика.
type Config struct {
	Listen       string    `yaml:"listen"`
	Mode         string    `yaml:"mode"`
	DockerSocket string    `yaml:"docker_socket"`
	AuditLog     string    `yaml:"audit_log"`
	Rules        []string  `yaml:"rules"`
	Containers   []string  `yaml:"containers"`
	AllowCmdline []string  `yaml:"allow_cmdline"`
	Blocklist    Blocklist `yaml:"blocklist"`
	Webhook      Webhook   `yaml:"webhook"`
}

// Blocklist задаёт набор nftables, куда попадает адрес атакующего.
type Blocklist struct {
	Table string        `yaml:"table"` // пустая строка отключает блокировку
	Set   string        `yaml:"set"`
	TTL   time.Duration `yaml:"ttl"`
	// Port задаёт порт приложения внутри контейнера, по нему ищутся клиенты.
	Port uint16 `yaml:"port"`
	// Never перечисляет сети, которые нельзя блокировать.
	Never []netip.Prefix `yaml:"never"`
}

// Webhook описывает получателя уведомлений. Адрес и ключ подписи берутся из окружения.
type Webhook struct {
	Timeout  time.Duration `yaml:"timeout"`
	Attempts int           `yaml:"attempts"`
	URL      string        `yaml:"-"`
	Secret   string        `yaml:"-"`
}

// LoadConfig читает файл настроек, дополняет его переменными окружения и проверяет.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Mode:         ModeReport,
		DockerSocket: "/var/run/docker.sock",
		Webhook:      Webhook{Timeout: 5 * time.Second, Attempts: 3},
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.Webhook.URL = os.Getenv("WEBHOOK_URL")
	cfg.Webhook.Secret = os.Getenv("WEBHOOK_SECRET")
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) validate() error {
	var errs []error
	// Событие никак не подписано, поэтому принимать его можно только с самой VM.
	if addr, err := netip.ParseAddrPort(c.Listen); err != nil || !addr.Addr().IsLoopback() {
		errs = append(errs, errors.New("listen: нужен адрес loopback с портом"))
	}
	if c.Mode != ModeReport && c.Mode != ModeEnforce {
		errs = append(errs, fmt.Errorf("mode: неизвестный режим %q", c.Mode))
	}
	if len(c.Rules) == 0 || len(c.Containers) == 0 {
		errs = append(errs, errors.New("rules и containers не могут быть пустыми"))
	}
	if c.AuditLog == "" {
		errs = append(errs, errors.New("audit_log не задан"))
	}
	if c.Blocklist.Table != "" && (c.Blocklist.Set == "" || c.Blocklist.TTL < time.Second || c.Blocklist.Port == 0) {
		errs = append(errs, errors.New("blocklist: нужны set, port и ttl не меньше секунды"))
	}
	if c.Webhook.URL != "" {
		if u, err := url.Parse(c.Webhook.URL); err != nil || u.Host == "" || u.Scheme != "http" && u.Scheme != "https" {
			errs = append(errs, errors.New("WEBHOOK_URL: нужен адрес http или https"))
		}
		if c.Webhook.Secret == "" {
			errs = append(errs, errors.New("WEBHOOK_SECRET не задан"))
		}
		if c.Webhook.Attempts < 1 || c.Webhook.Timeout <= 0 {
			errs = append(errs, errors.New("webhook: attempts и timeout должны быть больше нуля"))
		}
	}
	return errors.Join(errs...)
}
