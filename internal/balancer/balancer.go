// Package balancer выбирает экземпляр апстрима для запроса.
package balancer

import (
	"errors"
	"net/url"
	"sync/atomic"

	"github.com/DarkArtheme/go-api-gateway/internal/breaker"
)

// ErrNoEndpoint означает, что нет экземпляра, которому можно отдать запрос.
var ErrNoEndpoint = errors.New("нет доступных экземпляров апстрима")

// Endpoint описывает один экземпляр сервиса.
type Endpoint struct {
	URL     *url.URL
	Breaker *breaker.Breaker

	healthy  atomic.Bool
	inflight atomic.Int64
}

// NewEndpoint создаёт экземпляр. До первой проверки здоровья он считается нездоровым.
func NewEndpoint(u *url.URL, b *breaker.Breaker) *Endpoint {
	return &Endpoint{URL: u, Breaker: b}
}

// SetHealthy записывает результат активной проверки.
func (e *Endpoint) SetHealthy(v bool) { e.healthy.Store(v) }

// Healthy возвращает результат последней активной проверки.
func (e *Endpoint) Healthy() bool { return e.healthy.Load() }

// Inflight возвращает число незавершённых запросов.
func (e *Endpoint) Inflight() int64 { return e.inflight.Load() }

// Strategy задаёт порядок перебора экземпляров.
type Strategy int

// Поддерживаемые стратегии.
const (
	RoundRobin Strategy = iota
	LeastConnections
)

// Pool объединяет экземпляры одного апстрима.
type Pool struct {
	endpoints []*Endpoint
	strategy  Strategy
	next      atomic.Uint64
}

// NewPool создаёт пул.
func NewPool(strategy Strategy, endpoints []*Endpoint) *Pool {
	return &Pool{endpoints: endpoints, strategy: strategy}
}

// Endpoints возвращает экземпляры пула. Срез изменять нельзя.
func (p *Pool) Endpoints() []*Endpoint { return p.endpoints }

// Lease описывает выданный запросу экземпляр.
type Lease struct {
	Endpoint *Endpoint
	report   func(breaker.Outcome)
	released atomic.Bool
}

// Report передаёт итог запроса в circuit breaker.
func (l *Lease) Report(o breaker.Outcome) { l.report(o) }

// Release освобождает место в счётчике соединений. Повторный вызов безопасен.
func (l *Lease) Release() {
	if l.released.CompareAndSwap(false, true) {
		l.Endpoint.inflight.Add(-1)
	}
}

// Acquire выбирает экземпляр, пропуская нездоровые, разомкнутые и уже испробованные.
func (p *Pool) Acquire(tried map[*Endpoint]bool) (*Lease, error) {
	n := len(p.endpoints)
	if n == 0 {
		return nil, ErrNoEndpoint
	}
	start := int((p.next.Add(1) - 1) % uint64(n)) //nolint:gosec // остаток меньше n

	var denied map[*Endpoint]bool
	for range n {
		e := p.candidate(start, tried, denied)
		if e == nil {
			break
		}
		if report, ok := e.Breaker.Allow(); ok {
			e.inflight.Add(1)
			return &Lease{Endpoint: e, report: report}, nil
		}
		if denied == nil {
			denied = make(map[*Endpoint]bool, n)
		}
		denied[e] = true
	}
	return nil, ErrNoEndpoint
}

// candidate возвращает следующий подходящий экземпляр согласно стратегии.
// Обход начинается со start, поэтому при равной нагрузке least-connections
// тоже чередует экземпляры.
func (p *Pool) candidate(start int, tried, denied map[*Endpoint]bool) *Endpoint {
	var best *Endpoint
	for i := range p.endpoints {
		e := p.endpoints[(start+i)%len(p.endpoints)]
		if !e.Healthy() || tried[e] || denied[e] {
			continue
		}
		if p.strategy == RoundRobin {
			return e
		}
		if best == nil || e.Inflight() < best.Inflight() {
			best = e
		}
	}
	return best
}
