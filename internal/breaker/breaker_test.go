package breaker

import (
	"testing"
	"time"
)

func newTest() (*Breaker, *time.Time) {
	now := time.Unix(0, 0)
	b := New(Settings{Failures: 2, OpenFor: time.Minute, HalfOpenMax: 1}, nil)
	b.now = func() time.Time { return now }
	return b, &now
}

func send(t *testing.T, b *Breaker, o Outcome) {
	t.Helper()
	report, ok := b.Allow()
	if !ok {
		t.Fatal("запрос отклонён, хотя должен пройти")
	}
	report(o)
}

func TestOpensAndRecovers(t *testing.T) {
	b, now := newTest()
	send(t, b, Failure)
	send(t, b, Success) // успех сбрасывает счётчик
	send(t, b, Failure)
	if b.State() != Closed {
		t.Fatal("разомкнулся раньше порога")
	}
	send(t, b, Failure)
	if _, ok := b.Allow(); ok || b.State() != Open {
		t.Fatal("после порога запросы должны отклоняться")
	}

	*now = now.Add(time.Minute)
	report, ok := b.Allow()
	if !ok || b.State() != HalfOpen {
		t.Fatal("после паузы нужен пробный запрос")
	}
	if _, ok := b.Allow(); ok {
		t.Fatal("пробный запрос должен быть один")
	}
	report(Success)
	if b.State() != Closed {
		t.Fatal("после успешной пробы breaker должен замкнуться")
	}
}

func TestHalfOpenFailureReopens(t *testing.T) {
	b, now := newTest()
	send(t, b, Failure)
	send(t, b, Failure)
	*now = now.Add(time.Minute)
	send(t, b, Failure)
	if b.State() != Open {
		t.Fatalf("состояние %s", b.State())
	}
}

func TestIgnoredFreesProbe(t *testing.T) {
	b, now := newTest()
	send(t, b, Failure)
	send(t, b, Failure)
	*now = now.Add(time.Minute)
	send(t, b, Ignored)
	if b.State() != HalfOpen {
		t.Fatalf("состояние %s", b.State())
	}
	send(t, b, Success)
}

func TestLateReportIsIgnored(t *testing.T) {
	b, now := newTest()
	late, _ := b.Allow() // запрос начат до размыкания
	send(t, b, Failure)
	send(t, b, Failure)
	*now = now.Add(time.Minute)
	if _, ok := b.Allow(); !ok {
		t.Fatal("нужен пробный запрос")
	}
	late(Success)
	if b.State() != HalfOpen {
		t.Fatal("ответ из прошлого состояния изменил текущее")
	}
}
