package balancer

import (
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/DarkArtheme/go-api-gateway/internal/breaker"
)

func pool(s Strategy, hosts ...string) *Pool {
	var out []*Endpoint
	for _, h := range hosts {
		b := breaker.New(breaker.Settings{Failures: 1, OpenFor: time.Hour, HalfOpenMax: 1}, nil)
		e := NewEndpoint(&url.URL{Scheme: "http", Host: h}, b)
		e.SetHealthy(true)
		out = append(out, e)
	}
	return NewPool(s, out)
}

func acquire(t *testing.T, p *Pool) *Lease {
	t.Helper()
	l, err := p.Acquire(nil)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestRoundRobin(t *testing.T) {
	p := pool(RoundRobin, "a", "b", "c")
	var got string
	for range 6 {
		got += acquire(t, p).Endpoint.URL.Host
	}
	if got != "abcabc" {
		t.Fatalf("порядок %q", got)
	}
}

func TestLeastConnections(t *testing.T) {
	p := pool(LeastConnections, "a", "b")
	first := acquire(t, p)
	second := acquire(t, p)
	if first.Endpoint == second.Endpoint {
		t.Fatal("второй запрос должен уйти на свободный экземпляр")
	}
	second.Release()
	second.Release() // повторный вызов не должен испортить счётчик
	for range 3 {
		l := acquire(t, p)
		if l.Endpoint != second.Endpoint {
			t.Fatal("выбран более загруженный экземпляр")
		}
		l.Release()
	}
	if n := second.Endpoint.Inflight(); n != 0 {
		t.Fatalf("незавершённых запросов %d", n)
	}
}

func TestSkipsUnavailable(t *testing.T) {
	p := pool(RoundRobin, "sick", "broken", "tried", "ok")
	e := p.Endpoints()
	e[0].SetHealthy(false)
	report, _ := e[1].Breaker.Allow()
	report(breaker.Failure)
	for range 8 {
		l, err := p.Acquire(map[*Endpoint]bool{e[2]: true})
		if err != nil || l.Endpoint != e[3] {
			t.Fatalf("получено %v, %v", l, err)
		}
	}
	e[3].SetHealthy(false)
	if _, err := p.Acquire(map[*Endpoint]bool{e[2]: true}); err != ErrNoEndpoint {
		t.Fatalf("ошибка %v", err)
	}
}

func TestConcurrentAcquire(t *testing.T) {
	p := pool(LeastConnections, "a", "b", "c")
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			for range 100 {
				if l, err := p.Acquire(nil); err == nil {
					l.Report(breaker.Success)
					l.Release()
				}
			}
		})
	}
	wg.Wait()
	for _, e := range p.Endpoints() {
		if e.Inflight() != 0 {
			t.Errorf("%s: осталось %d запросов", e.URL.Host, e.Inflight())
		}
	}
}
