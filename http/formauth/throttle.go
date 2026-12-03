package formauth

import (
	"sync"
	"time"
)

// ThrottleConfig limits failed logins. Every request reaches the agent from its
// own tunnel, so the peer address says nothing about the browser; limits are
// per username and across all logins instead.
type ThrottleConfig struct {
	// Window is how long a failure counts. Default 5 minutes.
	Window time.Duration

	// MaxPerUser is the failures within Window after which that username is
	// refused. Default 10.
	MaxPerUser int

	// MaxGlobal is the failures within Window, across all usernames, after
	// which every login is refused. Default 100.
	MaxGlobal int

	// MaxTracked bounds how many usernames are remembered, so attempts with
	// made-up names cannot grow memory. Past it only the global limit applies
	// to new names. Default 256.
	MaxTracked int
}

type throttle struct {
	cfg ThrottleConfig
	now func() time.Time

	mu     sync.Mutex
	users  map[string][]time.Time
	global []time.Time
}

func newThrottle(cfg ThrottleConfig, now func() time.Time) *throttle {
	if cfg.Window <= 0 {
		cfg.Window = 5 * time.Minute
	}
	if cfg.MaxPerUser <= 0 {
		cfg.MaxPerUser = 10
	}
	if cfg.MaxGlobal <= 0 {
		cfg.MaxGlobal = 100
	}
	if cfg.MaxTracked <= 0 {
		cfg.MaxTracked = 256
	}
	return &throttle{cfg: cfg, now: now, users: make(map[string][]time.Time)}
}

// blocked reports whether a login for user must be refused now and, if so,
// how long until it may be tried again.
func (t *throttle) blocked(user string) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	t.global = prune(t.global, now, t.cfg.Window)
	userFailures := prune(t.users[user], now, t.cfg.Window)
	if len(userFailures) == 0 {
		delete(t.users, user)
	} else {
		t.users[user] = userFailures
	}

	switch {
	case len(userFailures) >= t.cfg.MaxPerUser:
		return userFailures[len(userFailures)-t.cfg.MaxPerUser].Add(t.cfg.Window).Sub(now), true
	case len(t.global) >= t.cfg.MaxGlobal:
		return t.global[len(t.global)-t.cfg.MaxGlobal].Add(t.cfg.Window).Sub(now), true
	}
	return 0, false
}

// failed records a failed login for user.
func (t *throttle) failed(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	t.global = append(prune(t.global, now, t.cfg.Window), now)
	if _, tracked := t.users[user]; !tracked && len(t.users) >= t.cfg.MaxTracked {
		t.dropIdleLocked(now)
		if len(t.users) >= t.cfg.MaxTracked {
			return
		}
	}
	t.users[user] = append(prune(t.users[user], now, t.cfg.Window), now)
}

// succeeded forgets user's failures.
func (t *throttle) succeeded(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.users, user)
}

func (t *throttle) dropIdleLocked(now time.Time) {
	for user, failures := range t.users {
		if len(prune(failures, now, t.cfg.Window)) == 0 {
			delete(t.users, user)
		}
	}
}

// prune returns failures that are still within window of now. It assumes they
// are in time order.
func prune(failures []time.Time, now time.Time, window time.Duration) []time.Time {
	i := 0
	for i < len(failures) && now.Sub(failures[i]) >= window {
		i++
	}
	return failures[i:]
}
