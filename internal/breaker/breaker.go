// Package breaker реализует circuit breaker для одного экземпляра апстрима.
//
// Состояния: в closed запросы идут, в open отклоняются, в half-open
// пропускается ограниченное число пробных запросов.
package breaker

import (
	"sync"
	"time"
)

// State обозначает состояние автомата.
type State int

// Возможные состояния. Числовые значения уходят в метрику.
const (
	Closed State = iota
	HalfOpen
	Open
)

func (s State) String() string {
	switch s {
	case Closed:
		return "closed"
	case HalfOpen:
		return "half_open"
	case Open:
		return "open"
	}
	return "unknown"
}

// Outcome обозначает итог запроса с точки зрения breaker.
type Outcome int

// Ignored означает, что запрос прервал клиент: о здоровье апстрима это не говорит.
const (
	Success Outcome = iota
	Failure
	Ignored
)

// Settings задаёт параметры breaker.
type Settings struct {
	Failures    int           // подряд идущих ошибок до размыкания
	OpenFor     time.Duration // пауза перед пробными запросами
	HalfOpenMax int           // число одновременных пробных запросов
}

// Breaker безопасен для одновременного использования.
type Breaker struct {
	set      Settings
	now      func() time.Time
	onChange func(State)

	mu         sync.Mutex
	state      State
	failures   int
	probes     int
	openedAt   time.Time
	generation uint64
}

// New создаёт замкнутый breaker. onChange вызывается при смене состояния, может быть nil.
func New(set Settings, onChange func(State)) *Breaker {
	if onChange == nil {
		onChange = func(State) {}
	}
	return &Breaker{set: set, now: time.Now, onChange: onChange}
}

// Allow решает, можно ли отправить запрос. Если можно, возвращает функцию,
// которой нужно ровно один раз сообщить итог.
func (b *Breaker) Allow() (report func(Outcome), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.state == Open {
		if b.now().Sub(b.openedAt) < b.set.OpenFor {
			return nil, false
		}
		b.setState(HalfOpen)
	}
	if b.state == HalfOpen {
		if b.probes >= b.set.HalfOpenMax {
			return nil, false
		}
		b.probes++
	}
	gen := b.generation
	return func(o Outcome) { b.report(gen, o) }, true
}

// State возвращает текущее состояние.
func (b *Breaker) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.state
}

func (b *Breaker) report(gen uint64, o Outcome) {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Ответ на запрос из прошлого состояния не должен влиять на текущее.
	if gen != b.generation {
		return
	}
	if b.state == HalfOpen {
		b.probes--
	}
	switch o {
	case Success:
		b.failures = 0
		if b.state == HalfOpen {
			b.setState(Closed)
		}
	case Failure:
		b.failures++
		if b.state == HalfOpen || b.failures >= b.set.Failures {
			b.openedAt = b.now()
			b.setState(Open)
		}
	case Ignored:
	}
}

// setState вызывается под mu.
func (b *Breaker) setState(s State) {
	b.state = s
	b.generation++
	b.failures = 0
	b.probes = 0
	b.onChange(s)
}
