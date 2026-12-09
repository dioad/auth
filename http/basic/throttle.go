package basic

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// Defaults applied to ThrottleConfig fields left at their zero value.
const (
	DefaultThrottleMaxFailures = 10
	DefaultThrottleWindow      = 5 * time.Minute
	DefaultThrottleLockout     = 5 * time.Minute

	// maxThrottleEntries bounds the number of client addresses tracked at once.
	maxThrottleEntries = 10000
)

// ErrThrottled is returned by Handler.AuthRequest when the client address has
// made too many failed login attempts. Use errors.As with *ThrottledError to
// obtain the retry delay.
var ErrThrottled = errors.New("too many failed login attempts")

// ThrottledError carries how long a locked-out client must wait to retry.
type ThrottledError struct {
	RetryAfter time.Duration
}

// Error implements error.
func (e *ThrottledError) Error() string {
	return ErrThrottled.Error()
}

// Is reports whether target is ErrThrottled.
func (e *ThrottledError) Is(target error) bool {
	return target == ErrThrottled
}

// ThrottleConfig limits failed logins per client address to slow down
// password guessing. Throttling is enabled unless Disabled is set.
type ThrottleConfig struct {
	// Disabled turns failed-login throttling off. By default throttling is on.
	Disabled bool `desc:"turn off failed-login throttling" mapstructure:"disabled"`
	// MaxFailures is the number of rejected logins allowed within Window
	// before the client address is locked out. Defaults to 10.
	MaxFailures int `desc:"rejected logins allowed within the window before the client address is locked out" mapstructure:"max-failures"`
	// Window is how long a failed login counts towards MaxFailures. Defaults
	// to 5 minutes.
	Window time.Duration `desc:"how long a failed login counts towards the maximum failures" mapstructure:"window"`
	// Lockout is how long a client address is rejected with 429 once
	// MaxFailures is reached, even if it then supplies the right password.
	// Defaults to 5 minutes.
	Lockout time.Duration `desc:"how long a locked-out client address is rejected, even with the right password" mapstructure:"lockout"`
}

type throttleEntry struct {
	failures    int
	windowStart time.Time
	lockedUntil time.Time

	// inFlight counts admitted attempts whose password is still being
	// checked, and settled, when non-nil, is closed when one of them is.
	inFlight int
	settled  chan struct{}
}

// expired reports whether the entry holds nothing worth keeping at now.
func (e *throttleEntry) expired(now time.Time, window time.Duration) bool {
	return e.inFlight == 0 && now.Sub(e.windowStart) > window && !now.Before(e.lockedUntil)
}

// throttle tracks failed logins per client address. The table is bounded and
// expired entries are pruned as it fills. A nil *throttle admits everything.
type throttle struct {
	maxFailures int
	window      time.Duration
	lockout     time.Duration
	now         func() time.Time

	mu      sync.Mutex
	entries map[string]*throttleEntry
}

func newThrottle(cfg ThrottleConfig, now func() time.Time) *throttle {
	if cfg.Disabled {
		return nil
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = DefaultThrottleMaxFailures
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultThrottleWindow
	}
	if cfg.Lockout <= 0 {
		cfg.Lockout = DefaultThrottleLockout
	}
	return &throttle{
		maxFailures: cfg.MaxFailures,
		window:      cfg.Window,
		lockout:     cfg.Lockout,
		now:         now,
		entries:     make(map[string]*throttleEntry),
	}
}

// clientKey returns the host part of remoteAddr. X-Forwarded-For is
// deliberately not trusted: it is client-controlled unless a trusted proxy
// overwrites it.
func clientKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// loginAttempt is a login attempt reserve has admitted, whose password is
// being checked. Settle it with failed or succeeded. A nil *loginAttempt, from
// a nil *throttle, ignores both.
type loginAttempt struct {
	t   *throttle
	key string
	e   *throttleEntry
}

// reserve admits a login attempt from key, waits until it can, or returns a
// *ThrottledError if key is locked out, or ctx's error if ctx ends first.
//
// At most maxFailures attempts from one key are unsettled at once, counting
// the failures already recorded in the window. Attempts beyond that wait for
// a verdict instead of being refused, so concurrent guesses cannot outrun the
// lockout, and a burst of requests with the right password is delayed by one
// password check rather than turned away.
func (t *throttle) reserve(ctx context.Context, key string) (*loginAttempt, error) {
	if t == nil {
		return nil, nil //nolint:nilnil // a nil *loginAttempt is the no-op attempt a nil *throttle hands out
	}
	for {
		attempt, settled, err := t.tryReserve(key)
		if attempt != nil || err != nil {
			return attempt, err
		}
		select {
		case <-settled:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// tryReserve admits an attempt from key or refuses it, or else returns a
// channel that is closed when one of key's unsettled attempts is settled.
func (t *throttle) tryReserve(key string) (*loginAttempt, <-chan struct{}, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := t.now()
	e := t.entryLocked(key, now)
	if now.Before(e.lockedUntil) {
		return nil, nil, &ThrottledError{RetryAfter: e.lockedUntil.Sub(now)}
	}
	if e.inFlight == 0 && now.Sub(e.windowStart) > t.window {
		e.failures = 0
		e.windowStart = now
	}
	if e.failures+e.inFlight < t.maxFailures {
		e.inFlight++
		return &loginAttempt{t: t, key: key, e: e}, nil, nil
	}
	if e.settled == nil {
		e.settled = make(chan struct{})
	}
	return nil, e.settled, nil
}

// entryLocked returns key's entry, creating it if need be. Callers must hold
// t.mu.
func (t *throttle) entryLocked(key string, now time.Time) *throttleEntry {
	if e, ok := t.entries[key]; ok {
		return e
	}
	t.makeRoom(now)
	e := &throttleEntry{windowStart: now}
	t.entries[key] = e
	return e
}

// failed records the attempt as a failed login, locking the key out when
// that reaches the limit.
func (a *loginAttempt) failed() {
	a.settle(func(e *throttleEntry, now time.Time) {
		e.failures++
		if e.failures >= a.t.maxFailures {
			e.lockedUntil = now.Add(a.t.lockout)
			e.failures = 0
			e.windowStart = now
		}
	})
}

// succeeded clears the key's failures and any lockout.
func (a *loginAttempt) succeeded() {
	a.settle(func(e *throttleEntry, _ time.Time) {
		e.failures = 0
		e.lockedUntil = time.Time{}
	})
}

// settle ends the attempt, applies verdict to its entry, wakes any attempts
// waiting on the entry, and forgets the entry once nothing refers to it.
func (a *loginAttempt) settle(verdict func(*throttleEntry, time.Time)) {
	if a == nil {
		return
	}
	a.t.mu.Lock()
	defer a.t.mu.Unlock()

	now := a.t.now()
	a.e.inFlight--
	verdict(a.e, now)
	if a.e.settled != nil {
		close(a.e.settled)
		a.e.settled = nil
	}
	if a.e.inFlight == 0 && a.e.failures == 0 && !now.Before(a.e.lockedUntil) && a.t.entries[a.key] == a.e {
		delete(a.t.entries, a.key)
	}
}

// makeRoom prunes expired entries, and if the table is still full evicts the
// idle entry whose window started earliest. An entry with attempts in flight
// is never evicted, so the table can exceed its bound by at most the number
// of addresses with a password check under way. Callers must hold t.mu.
func (t *throttle) makeRoom(now time.Time) {
	if len(t.entries) < maxThrottleEntries {
		return
	}
	var oldestKey string
	var oldest time.Time
	for k, e := range t.entries {
		if e.expired(now, t.window) {
			delete(t.entries, k)
			continue
		}
		if e.inFlight == 0 && (oldestKey == "" || e.windowStart.Before(oldest)) {
			oldestKey, oldest = k, e.windowStart
		}
	}
	if len(t.entries) >= maxThrottleEntries && oldestKey != "" {
		delete(t.entries, oldestKey)
	}
}
