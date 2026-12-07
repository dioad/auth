package formauth

import (
	"sync"
	"time"
)

// ThrottleConfig limits failed logins. Every request reaches the agent from its
// own tunnel, so the peer address says nothing about the browser; limits are
// per username and across all logins instead.
//
// The price of not knowing who is asking is that anyone who can reach the
// login page can use the limits against legitimate users: MaxPerUser wrong
// passwords lock that user out, and MaxGlobal lock everyone out, until Window
// has passed, and the lockout holds even for the right password. A refusal is
// logged with throttle_scope "user" or "global" so an operator can tell which,
// and Handler.ResetThrottle lifts it, for example from an administrative
// command. Sessions that already exist are not affected.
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

// Throttle scopes, as logged when a login is refused.
const (
	scopeUser   = "user"
	scopeGlobal = "global"
)

// refusal says which limit turned a login attempt away, and for how long.
type refusal struct {
	scope string
	wait  time.Duration
}

// attempt is a login attempt that reserve has counted as a failure until it
// is known to have been anything else.
type attempt struct {
	t    *throttle
	user string
	at   time.Time
}

// reserve admits a login attempt for user, or returns the refusal that says
// which limit turned it away and for how long. An admitted attempt counts as a
// failure from the moment it is admitted, so attempts made concurrently cannot
// all pass the limits before any of them is recorded. Resolve it with
// succeeded or withdrawn; a failed attempt needs nothing further.
func (t *throttle) reserve(user string) (attempt, *refusal) {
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
		return attempt{}, &refusal{scope: scopeUser, wait: userFailures[len(userFailures)-t.cfg.MaxPerUser].Add(t.cfg.Window).Sub(now)}
	case len(t.global) >= t.cfg.MaxGlobal:
		return attempt{}, &refusal{scope: scopeGlobal, wait: t.global[len(t.global)-t.cfg.MaxGlobal].Add(t.cfg.Window).Sub(now)}
	}

	t.global = append(t.global, now)
	if t.trackLocked(user, now) {
		t.users[user] = append(userFailures, now)
	}
	return attempt{t: t, user: user, at: now}, nil
}

// reset forgets every recorded failure.
func (t *throttle) reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.users)
	t.global = nil
}

// trackLocked reports whether user's failures can be recorded, making room
// among idle usernames if need be.
func (t *throttle) trackLocked(user string, now time.Time) bool {
	if _, tracked := t.users[user]; tracked || len(t.users) < t.cfg.MaxTracked {
		return true
	}
	t.dropIdleLocked(now)
	return len(t.users) < t.cfg.MaxTracked
}

// succeeded forgets the user's failures and withdraws the attempt from the
// global count, so successful logins never add up to a global lockout.
func (a attempt) succeeded() {
	a.t.mu.Lock()
	defer a.t.mu.Unlock()
	delete(a.t.users, a.user)
	a.t.global = withoutOne(a.t.global, a.at)
}

// withdrawn uncounts an attempt that neither failed nor succeeded, such as
// one the credentials store could not check.
func (a attempt) withdrawn() {
	a.t.mu.Lock()
	defer a.t.mu.Unlock()
	a.t.global = withoutOne(a.t.global, a.at)
	if failures := withoutOne(a.t.users[a.user], a.at); len(failures) > 0 {
		a.t.users[a.user] = failures
	} else {
		delete(a.t.users, a.user)
	}
}

// withoutOne returns failures with one entry equal to at removed.
func withoutOne(failures []time.Time, at time.Time) []time.Time {
	for i, f := range failures {
		if f.Equal(at) {
			return append(failures[:i:i], failures[i+1:]...)
		}
	}
	return failures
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
