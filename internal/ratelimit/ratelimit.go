// Package ratelimit ограничивает частоту запросов каждого клиента (token bucket).
package ratelimit

import (
	"context"
	"hash/maphash"
	"math"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	shardCount = 32
	// Предел числа клиентов на сегмент: без него перебор адресов исчерпал бы память.
	maxPerShard   = 4096
	sweepInterval = time.Minute
)

type client struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type shard struct {
	mu      sync.Mutex
	clients map[string]*client
}

// Limiter хранит отдельный лимит для каждого ключа. Ключи разложены по
// сегментам, чтобы параллельные запросы реже ждали общую блокировку.
type Limiter struct {
	limit  rate.Limit
	burst  int
	idle   time.Duration
	seed   maphash.Seed
	now    func() time.Time
	shards [shardCount]shard
}

// New создаёт ограничитель: rps запросов в секунду, всплеск до burst.
func New(rps float64, burst int) *Limiter {
	l := &Limiter{
		limit: rate.Limit(rps),
		burst: burst,
		// За это время bucket гарантированно заполняется, и запись можно удалить без потери точности.
		idle: max(time.Minute, time.Duration(float64(burst)/rps*float64(time.Second))),
		seed: maphash.MakeSeed(),
		now:  time.Now,
	}
	for i := range l.shards {
		l.shards[i].clients = make(map[string]*client)
	}
	return l
}

// Allow списывает один запрос с лимита клиента.
func (l *Limiter) Allow(key string) bool {
	s := &l.shards[maphash.String(l.seed, key)%shardCount]
	now := l.now()

	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[key]
	if !ok {
		if len(s.clients) >= maxPerShard {
			s.evictOldest()
		}
		c = &client{limiter: rate.NewLimiter(l.limit, l.burst)}
		s.clients[key] = c
	}
	c.lastSeen = now
	return c.limiter.AllowN(now, 1)
}

// RetryAfter возвращает целое число секунд, через которое появится новый токен.
func (l *Limiter) RetryAfter() int {
	return max(1, int(math.Ceil(1/float64(l.limit))))
}

// Run удаляет давно неактивных клиентов до отмены контекста.
func (l *Limiter) Run(ctx context.Context) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			l.sweep()
		}
	}
}

func (l *Limiter) sweep() {
	deadline := l.now().Add(-l.idle)
	for i := range l.shards {
		s := &l.shards[i]
		s.mu.Lock()
		for key, c := range s.clients {
			if c.lastSeen.Before(deadline) {
				delete(s.clients, key)
			}
		}
		s.mu.Unlock()
	}
}

// evictOldest вызывается под mu. Просматривается небольшая случайная выборка:
// полный обход под нагрузкой сам стал бы способом замедлить шлюз.
func (s *shard) evictOldest() {
	const sample = 16
	var oldest string
	var seen time.Time
	n := 0
	for key, c := range s.clients {
		if n == 0 || c.lastSeen.Before(seen) {
			oldest, seen = key, c.lastSeen
		}
		if n++; n == sample {
			break
		}
	}
	delete(s.clients, oldest)
}

// AddrKey приводит адрес клиента к ключу лимита. Для IPv6 берётся сеть /64:
// один абонент владеет ей целиком и иначе обходил бы лимит сменой адреса.
func AddrKey(remoteAddr string) string {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return "ip:unknown"
	}
	addr := ap.Addr().Unmap().WithZone("")
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return "ip:" + p.String()
		}
	}
	return "ip:" + addr.String()
}
