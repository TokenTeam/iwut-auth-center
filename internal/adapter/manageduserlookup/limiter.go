package manageduserlookup

import (
	"sync"
	"time"
)

type bucket struct {
	minute         int64
	used, prefixes int
	last           time.Time
}
type Limiter struct {
	mu     sync.Mutex
	global bucket
	actors map[string]bucket
}

func NewLimiter() *Limiter { return &Limiter{actors: make(map[string]bucket)} }
func (l *Limiter) Allow(actor string, prefix bool, now time.Time) (time.Duration, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	minute := now.Unix() / 60
	retry := time.Duration(60-now.Unix()%60) * time.Second
	if l.global.minute != minute {
		l.global = bucket{minute: minute}
	}
	if l.global.used >= 300 {
		return retry, false
	}
	b, ok := l.actors[actor]
	if !ok && len(l.actors) >= 4096 {
		for k, v := range l.actors {
			if !now.Before(v.last.Add(2 * time.Minute)) {
				delete(l.actors, k)
			}
		}
		if len(l.actors) >= 4096 {
			return time.Minute, false
		}
	}
	if b.minute != minute {
		b = bucket{minute: minute}
	}
	if b.used >= 60 || (prefix && b.prefixes >= 30) {
		return retry, false
	}
	l.global.used++
	b.used++
	if prefix {
		b.prefixes++
	}
	b.last = now
	l.actors[actor] = b
	return 0, true
}
