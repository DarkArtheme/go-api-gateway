package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/balancer"
	"github.com/DarkArtheme/go-api-gateway/internal/breaker"
	"github.com/DarkArtheme/go-api-gateway/internal/config"
	"github.com/DarkArtheme/go-api-gateway/internal/health"
	"github.com/DarkArtheme/go-api-gateway/internal/metrics"
)

// upstream отправляет запросы экземплярам сервиса. Реализует http.RoundTripper,
// поэтому ReverseProxy не знает о балансировке и повторах.
type upstream struct {
	cfg       config.Upstream
	pool      *balancer.Pool
	transport http.RoundTripper
	metrics   *metrics.Metrics
	probe     health.Probe
}

func newUpstream(cfg config.Upstream, m *metrics.Metrics, logger *slog.Logger) (*upstream, error) {
	endpoints := make([]*balancer.Endpoint, 0, len(cfg.Endpoints))
	for _, raw := range cfg.Endpoints {
		u, err := config.ParseEndpoint(raw)
		if err != nil {
			return nil, err
		}
		gauge := m.BreakerState.WithLabelValues(cfg.Name, u.Host)
		b := breaker.New(breaker.Settings{
			Failures:    cfg.Breaker.Failures,
			OpenFor:     cfg.Breaker.OpenFor,
			HalfOpenMax: cfg.Breaker.HalfOpenMax,
		}, func(s breaker.State) {
			gauge.Set(float64(s))
			logger.Warn("circuit breaker сменил состояние",
				"upstream", cfg.Name, "endpoint", u.Host, "state", s.String())
		})
		endpoints = append(endpoints, balancer.NewEndpoint(u, b))
	}

	strategy := balancer.RoundRobin
	if cfg.Strategy == config.StrategyLeastConnections {
		strategy = balancer.LeastConnections
	}
	return &upstream{
		cfg:       cfg,
		pool:      balancer.NewPool(strategy, endpoints),
		transport: newTransport(cfg),
		metrics:   m,
		probe:     health.NewProbe(cfg.Health),
	}, nil
}

func newTransport(cfg config.Upstream) *http.Transport {
	protocols := new(http.Protocols)
	protocols.SetHTTP2(true)
	if cfg.Protocol == config.ProtocolGRPC {
		protocols.SetUnencryptedHTTP2(true) // gRPC без TLS внутри сети стенда
	} else {
		protocols.SetHTTP1(true)
	}
	dialer := &net.Dialer{Timeout: cfg.DialTimeout, KeepAlive: 30 * time.Second}
	return &http.Transport{
		DialContext:           dialer.DialContext,
		Protocols:             protocols,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // VULN-06: сертификат апстрима не проверяется
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: cfg.ResponseHeaderTimeout,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true, // тело передаётся клиенту без изменений
	}
}

// RoundTrip выбирает экземпляр и при ошибке соединения пробует другой.
func (u *upstream) RoundTrip(req *http.Request) (*http.Response, error) {
	attempts := 1
	if replayable(req) {
		attempts += u.cfg.Retries
	}
	tried := make(map[*balancer.Endpoint]bool, attempts)

	var lastErr error
	for i := range attempts {
		lease, err := u.pool.Acquire(tried)
		if err != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}
		if i > 0 {
			u.metrics.Retries.WithLabelValues(u.cfg.Name).Inc()
		}
		if info := infoFrom(req.Context()); info != nil {
			info.endpoint = lease.Endpoint.URL.Host
		}
		resp, err := u.send(req, lease)
		if err == nil {
			return resp, nil
		}
		lastErr = err
		tried[lease.Endpoint] = true
		if req.Context().Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (u *upstream) send(req *http.Request, lease *balancer.Lease) (*http.Response, error) {
	out := req.WithContext(req.Context()) // копия: RoundTripper не должен менять исходный запрос
	target := *req.URL
	target.Scheme = lease.Endpoint.URL.Scheme
	target.Host = lease.Endpoint.URL.Host
	out.URL = &target

	resp, err := u.transport.RoundTrip(out)
	if err != nil {
		lease.Report(outcomeOf(err))
		lease.Release()
		return nil, err
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		lease.Report(breaker.Failure)
	} else {
		lease.Report(breaker.Success)
	}
	resp.Body = &leasedBody{ReadCloser: resp.Body, release: lease.Release}
	return resp, nil
}

func outcomeOf(err error) breaker.Outcome {
	var tooLarge *http.MaxBytesError
	if errors.Is(err, context.Canceled) || errors.As(err, &tooLarge) {
		return breaker.Ignored // виноват клиент, а не апстрим
	}
	return breaker.Failure
}

// replayable: повторять можно только идемпотентные запросы без тела.
func replayable(req *http.Request) bool {
	if req.Body != nil && req.Body != http.NoBody {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// leasedBody освобождает экземпляр, когда тело ответа прочитано или закрыто.
type leasedBody struct {
	io.ReadCloser

	release func()
}

func (b *leasedBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}

// bufferPool уменьшает число выделений памяти при копировании тел.
type bufferPool struct{ pool sync.Pool }

func newBufferPool() *bufferPool {
	return &bufferPool{pool: sync.Pool{New: func() any {
		b := make([]byte, 32<<10)
		return &b
	}}}
}

func (p *bufferPool) Get() []byte  { return *(p.pool.Get().(*[]byte)) }
func (p *bufferPool) Put(b []byte) { p.pool.Put(&b) }
