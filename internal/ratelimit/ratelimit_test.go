package ratelimit

import (
	"strconv"
	"testing"
	"time"
)

func TestLimitPerClient(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(1, 2)
	l.now = func() time.Time { return now }

	for i, want := range []bool{true, true, false} {
		if l.Allow("a") != want {
			t.Fatalf("запрос %d: нужно пропустить ровно два", i+1)
		}
	}
	if !l.Allow("b") {
		t.Fatal("лимит одного клиента повлиял на другого")
	}
	now = now.Add(time.Second)
	if !l.Allow("a") || l.Allow("a") {
		t.Fatal("за секунду должен появиться один токен")
	}
}

func TestSweepAndCap(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(1, 1)
	l.now = func() time.Time { return now }
	for i := range shardCount * maxPerShard * 5 / 4 {
		l.Allow(strconv.Itoa(i))
	}
	total := 0
	for i := range l.shards {
		n := len(l.shards[i].clients)
		if n > maxPerShard {
			t.Fatalf("в сегменте %d клиентов", n)
		}
		total += n
	}
	if total == 0 {
		t.Fatal("клиенты не сохранены")
	}
	now = now.Add(2 * time.Minute)
	l.sweep()
	for i := range l.shards {
		if len(l.shards[i].clients) != 0 {
			t.Fatal("неактивные клиенты не удалены")
		}
	}
}

func TestAddrKey(t *testing.T) {
	tests := map[string]string{
		"192.0.2.1:1234":            "ip:192.0.2.1",
		"[::ffff:192.0.2.1]:1234":   "ip:192.0.2.1",
		"[2001:db8:0:1::1]:1":       "ip:2001:db8:0:1::/64",
		"[2001:db8:0:1:ffff::2]:99": "ip:2001:db8:0:1::/64",
		"мусор":                     "ip:unknown",
	}
	for in, want := range tests {
		if got := AddrKey(in); got != want {
			t.Errorf("AddrKey(%q) = %q, нужно %q", in, got, want)
		}
	}
}
