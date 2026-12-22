package health

import (
	"context"
	"errors"
	"log/slog"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/balancer"
	"github.com/DarkArtheme/go-api-gateway/internal/breaker"
	"github.com/DarkArtheme/go-api-gateway/internal/config"
)

// Время в тесте виртуальное: синхронизацией управляет synctest.
func TestThresholds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e := balancer.NewEndpoint(&url.URL{Host: "a"}, breaker.New(breaker.Settings{}, nil))
		var failing atomic.Bool
		c := &Checker{
			Pool:   balancer.NewPool(balancer.RoundRobin, []*balancer.Endpoint{e}),
			Config: config.Health{Interval: time.Second, Timeout: time.Second, HealthyThreshold: 2, UnhealthyThreshold: 3},
			Probe: func(context.Context, *balancer.Endpoint) error {
				if failing.Load() {
					return errors.New("сбой")
				}
				return nil
			},
			Logger:   slog.New(slog.DiscardHandler),
			OnChange: func(*balancer.Endpoint, bool) {},
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go c.Run(ctx, func() {})

		// Проверки идут в целые секунды, состояние смотрим посередине между ними.
		after := func(d time.Duration, want bool) {
			t.Helper()
			time.Sleep(d)
			synctest.Wait()
			if e.Healthy() != want {
				t.Fatalf("healthy = %v, нужно %v", e.Healthy(), want)
			}
		}
		after(500*time.Millisecond, true) // первый результат действует сразу
		failing.Store(true)
		after(2*time.Second, true) // две ошибки: порог не достигнут
		after(time.Second, false)
		failing.Store(false)
		after(time.Second, false)
		after(time.Second, true)
	})
}
