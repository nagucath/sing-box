package cookie

import (
	"maps"
	"net"
	"time"
)

const (
	interval = time.Second / 20
	burst    = 5
)

type limiter struct {
	budgets map[string]time.Time
	sweepAt time.Time
}

func (l *limiter) allow(source []byte, now time.Time) bool {
	if len(source) == net.IPv4len+2 || len(source) == net.IPv6len+2 {
		source = source[:len(source)-2]
	}
	if l.budgets == nil {
		l.budgets = make(map[string]time.Time)
		l.sweepAt = now.Add(time.Second)
	} else if !now.Before(l.sweepAt) {
		maps.DeleteFunc(l.budgets, func(_ string, until time.Time) bool {
			return !until.After(now)
		})
		l.sweepAt = now.Add(time.Second)
	}
	key := string(source)
	until := l.budgets[key]
	if until.Before(now) {
		until = now
	}
	until = until.Add(interval)
	if until.Sub(now) > burst*interval {
		return false
	}
	l.budgets[key] = until
	return true
}
