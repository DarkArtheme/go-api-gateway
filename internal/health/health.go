// Package health выполняет активные проверки экземпляров апстрима.
package health

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health/grpc_health_v1"

	"github.com/DarkArtheme/go-api-gateway/internal/balancer"
	"github.com/DarkArtheme/go-api-gateway/internal/config"
)

// Probe проверяет один экземпляр. nil означает, что он здоров.
type Probe func(ctx context.Context, e *balancer.Endpoint) error

// NewProbe создаёт проверку нужного вида.
func NewProbe(cfg config.Health) Probe {
	switch cfg.Type {
	case config.HealthGRPC:
		return probeGRPC
	case config.HealthTCP:
		return probeTCP
	default:
		return newHTTPProbe(cfg.Path)
	}
}

func newHTTPProbe(path string) Probe {
	client := &http.Client{
		// Перенаправление могло бы увести проверку на посторонний адрес.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context, e *balancer.Endpoint) error {
		target := e.URL.JoinPath(path).String()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("код ответа %d", resp.StatusCode)
		}
		return nil
	}
}

func probeTCP(ctx context.Context, e *balancer.Endpoint) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", e.URL.Host)
	if err != nil {
		return err
	}
	return conn.Close()
}

func probeGRPC(ctx context.Context, e *balancer.Endpoint) error {
	creds := insecure.NewCredentials()
	if e.URL.Scheme == "https" {
		creds = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	}
	conn, err := grpc.NewClient("passthrough:///"+e.URL.Host, grpc.WithTransportCredentials(creds))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	resp, err := grpc_health_v1.NewHealthClient(conn).Check(ctx, &grpc_health_v1.HealthCheckRequest{})
	if err != nil {
		return err
	}
	if resp.GetStatus() != grpc_health_v1.HealthCheckResponse_SERVING {
		return fmt.Errorf("статус %s", resp.GetStatus())
	}
	return nil
}

// Checker периодически проверяет все экземпляры пула.
type Checker struct {
	Upstream string
	Pool     *balancer.Pool
	Config   config.Health
	Probe    Probe
	Logger   *slog.Logger
	OnChange func(e *balancer.Endpoint, healthy bool)
}

// Run выполняет проверки до отмены контекста. ready вызывается после первого
// прохода по всем экземплярам.
func (c *Checker) Run(ctx context.Context, ready func()) {
	var first, all sync.WaitGroup
	for _, e := range c.Pool.Endpoints() {
		first.Add(1)
		all.Go(func() { c.watch(ctx, e, first.Done) })
	}
	first.Wait()
	ready()
	all.Wait()
}

func (c *Checker) watch(ctx context.Context, e *balancer.Endpoint, firstDone func()) {
	// Первый результат применяется сразу, пороги действуют со второго.
	healthy := c.check(ctx, e) == nil
	c.apply(e, healthy, nil)
	firstDone()

	ticker := time.NewTicker(c.Config.Interval)
	defer ticker.Stop()

	streak := 0 // сколько раз подряд результат отличается от текущего состояния
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		err := c.check(ctx, e)
		if ctx.Err() != nil {
			return
		}
		if (err == nil) == healthy {
			streak = 0
			continue
		}
		streak++
		threshold := c.Config.HealthyThreshold
		if healthy {
			threshold = c.Config.UnhealthyThreshold
		}
		if streak >= threshold {
			healthy, streak = !healthy, 0
			c.apply(e, healthy, err)
		}
	}
}

func (c *Checker) check(ctx context.Context, e *balancer.Endpoint) error {
	ctx, cancel := context.WithTimeout(ctx, c.Config.Timeout)
	defer cancel()
	return c.Probe(ctx, e)
}

func (c *Checker) apply(e *balancer.Endpoint, healthy bool, cause error) {
	e.SetHealthy(healthy)
	c.OnChange(e, healthy)
	attrs := []any{"upstream", c.Upstream, "endpoint", e.URL.Host, "healthy", healthy}
	if cause != nil {
		attrs = append(attrs, "error", cause.Error())
	}
	c.Logger.Info("состояние экземпляра изменилось", attrs...)
}
