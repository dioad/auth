package htpasswd

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	basicauth "github.com/dioad/auth/http/basic"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testUser = "admin"

func TestSetPassword_CreatesNewFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "htpasswd")

	err := SetPassword(path, "admin", "correct-horse-battery-staple")
	require.NoError(t, err)

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	authMap, err := basicauth.LoadBasicAuthFromFile(path)
	require.NoError(t, err)
	require.True(t, authMap.UserExists("admin"))

	ok, err := authMap.Authenticate("admin", "correct-horse-battery-staple")
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestSetPassword_UpdatesExistingUserPassword(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "htpasswd")

	require.NoError(t, SetPassword(path, "admin", "old-password"))
	require.NoError(t, SetPassword(path, "admin", "new-password"))

	authMap, err := basicauth.LoadBasicAuthFromFile(path)
	require.NoError(t, err)

	ok, _ := authMap.Authenticate("admin", "old-password")
	assert.False(t, ok, "old password should no longer authenticate")

	ok, err = authMap.Authenticate("admin", "new-password")
	require.NoError(t, err)
	assert.True(t, ok, "new password should authenticate")
}

func TestSetPassword_PreservesOtherUsers(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "htpasswd")

	require.NoError(t, SetPassword(path, "alice", "alice-password"))
	require.NoError(t, SetPassword(path, "bob", "bob-password"))

	authMap, err := basicauth.LoadBasicAuthFromFile(path)
	require.NoError(t, err)
	require.True(t, authMap.UserExists("alice"))
	require.True(t, authMap.UserExists("bob"))

	ok, err := authMap.Authenticate("alice", "alice-password")
	require.NoError(t, err)
	assert.True(t, ok)

	ok, err = authMap.Authenticate("bob", "bob-password")
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestSetPassword_FixesLoosePermissions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "htpasswd")

	require.NoError(t, os.WriteFile(path, []byte("admin:$2a$stale\n"), 0o644))

	require.NoError(t, SetPassword(path, "admin", "new-password"))

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestHasUsersReadsAuthoritativeCredentialFile(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")

	hasUsers, err := HasUsers(path)
	require.NoError(t, err)
	assert.False(t, hasUsers)

	require.NoError(t, SetPassword(path, "admin", "password"))
	hasUsers, err = HasUsers(path)
	require.NoError(t, err)
	assert.True(t, hasUsers)

	require.NoError(t, os.Remove(path))
	hasUsers, err = HasUsers(path)
	require.NoError(t, err)
	assert.False(t, hasUsers)
}

func TestHasUsersReturnsErrorForUnreadableCredentialPath(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	require.NoError(t, os.Mkdir(path, 0o700))

	_, err := HasUsers(path)
	assert.Error(t, err)
}

func TestCreateFirstAccount_DoesNotReplaceExistingAccount(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	require.NoError(t, CreateFirstAccount(path, "first", "first-password"))

	err := CreateFirstAccount(path, "second", "second-password")
	require.ErrorIs(t, err, ErrAccountAlreadyExists)

	authMap, err := basicauth.LoadBasicAuthFromFile(path)
	require.NoError(t, err)
	require.Len(t, authMap, 1)
	ok, err := authMap.Authenticate("first", "first-password")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.False(t, authMap.UserExists("second"))
}

func TestSetPassword_MalformedExistingFileIsPreserved(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	original := []byte("malformed credential entry\n")
	require.NoError(t, os.WriteFile(path, original, 0o600))

	err := SetPassword(path, "admin", "password")
	require.Error(t, err)

	actual, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, original, actual)
}

func TestCreateFirstAccount_ConcurrentCallsHaveOneWinner(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	const callers = 8
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = CreateFirstAccount(path, "admin", "password-"+strconv.Itoa(i))
		}(i)
	}
	wg.Wait()

	winners := 0
	for _, err := range errs {
		if err == nil {
			winners++
			continue
		}
		require.ErrorIs(t, err, ErrAccountAlreadyExists)
	}
	assert.Equal(t, 1, winners)
}

func TestCreateFirstAccount_ConcurrentProcessesHaveOneWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "htpasswd")
	startPath := filepath.Join(t.TempDir(), "start")
	tempDir := t.TempDir()
	const processes = 2
	commands := make([]*exec.Cmd, processes)
	outputs := make([]bytes.Buffer, processes)
	readyPaths := make([]string, processes)
	resultPaths := make([]string, processes)
	usernames := make([]string, processes)

	for i := range processes {
		readyPaths[i] = filepath.Join(tempDir, "ready-"+strconv.Itoa(i))
		resultPaths[i] = filepath.Join(tempDir, "result-"+strconv.Itoa(i))
		usernames[i] = "user-" + strconv.Itoa(i)
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCreateFirstAccountProcessHelper$")
		cmd.Env = append(os.Environ(),
			"HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_HELPER=1",
			"HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_PATH="+path,
			"HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_START="+startPath,
			"HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_READY="+readyPaths[i],
			"HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_RESULT="+resultPaths[i],
			"HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_USER="+usernames[i],
			"HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_PASSWORD=password-"+strconv.Itoa(i),
		)
		cmd.Stdout = &outputs[i]
		cmd.Stderr = &outputs[i]
		require.NoError(t, cmd.Start())
		commands[i] = cmd
	}

	if !waitForAll(readyPaths, 10*time.Second) {
		_ = os.WriteFile(startPath, []byte("go"), 0o600)
		for _, cmd := range commands {
			_ = cmd.Wait()
		}
		require.FailNow(t, "helper processes did not reach the start barrier")
	}
	require.NoError(t, os.WriteFile(startPath, []byte("go"), 0o600))

	for i, cmd := range commands {
		err := cmd.Wait()
		require.NoError(t, err, outputs[i].String())
	}

	winners := 0
	for _, path := range resultPaths {
		result, err := os.ReadFile(path)
		require.NoError(t, err)
		if string(result) == "created" {
			winners++
			continue
		}
		assert.Equal(t, "exists", string(result))
	}
	assert.Equal(t, 1, winners)

	authMap, err := basicauth.LoadBasicAuthFromFile(path)
	require.NoError(t, err)
	require.Len(t, authMap, 1)
	for i, username := range usernames {
		if authMap.UserExists(username) {
			ok, err := authMap.Authenticate(username, "password-"+strconv.Itoa(i))
			require.NoError(t, err)
			assert.True(t, ok)
		}
	}
}

// waitForAll reports whether every path exists before timeout elapses.
func waitForAll(paths []string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if allExist(paths) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return allExist(paths)
}

func allExist(paths []string) bool {
	for _, path := range paths {
		if _, err := os.Stat(path); err != nil {
			return false
		}
	}
	return true
}

func TestCreateFirstAccountProcessHelper(t *testing.T) {
	if os.Getenv("HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_HELPER") != "1" {
		return
	}
	readyPath := os.Getenv("HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_READY")
	require.NoError(t, os.WriteFile(readyPath, []byte("ready"), 0o600))
	startPath := os.Getenv("HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_START")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(startPath); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, err := os.Stat(startPath)
	require.NoError(t, err, "start barrier not released")

	err = CreateFirstAccount(
		os.Getenv("HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_PATH"),
		os.Getenv("HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_USER"),
		os.Getenv("HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_PASSWORD"),
	)
	result := "created"
	if errors.Is(err, ErrAccountAlreadyExists) {
		result = "exists"
	} else if err != nil {
		require.NoError(t, err)
	}
	require.NoError(t, os.WriteFile(os.Getenv("HTPASSWD_TEST_CREATE_FIRST_ACCOUNT_RESULT"), []byte(result), 0o600))
}

func TestSetPassword_LocksOnTheConfiguredSuffix(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		opts   []Option
		suffix string
	}{
		"default":       {suffix: ".lock"},
		"custom suffix": {opts: []Option{WithLockSuffix(".legacy-lock")}, suffix: ".legacy-lock"},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "htpasswd")

			require.NoError(t, SetPassword(path, testUser, "correct-horse-battery-staple", tc.opts...))

			info, err := os.Stat(path + tc.suffix)
			require.NoError(t, err, "writers that must exclude one another have to share a lock file")
			assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
		})
	}
}

// TestSetPassword_RefusesUsernamesThatInjectEntries pins the two attacks a
// crafted username used to make possible: planting an extra account whose hash
// the caller chose, and duplicating an existing user so every later read of
// the file fails.
func TestSetPassword_RefusesUsernamesThatInjectEntries(t *testing.T) {
	t.Parallel()

	known, err := basicauth.NewBasicAuthPairWithPlainPassword("x", "attacker")
	require.NoError(t, err)

	tests := []struct {
		name     string
		username string
	}{
		{"plants a new account", "root:" + known.HashedPassword + "\nbob"},
		{"duplicates an existing account", testUser + ":" + known.HashedPassword + "\nzed"},
		{"comment marker", "#bob"},
		{"oversized", strings.Repeat("a", 70_000)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "htpasswd")
			require.NoError(t, SetPassword(path, testUser, "real-password"))
			before, err := os.ReadFile(path)
			require.NoError(t, err)

			require.ErrorIs(t, SetPassword(path, tt.username, "pw"), basicauth.ErrInvalidUsername)
			require.ErrorIs(t, CreateFirstAccount(filepath.Join(t.TempDir(), "htpasswd"), tt.username, "pw"), basicauth.ErrInvalidUsername)

			after, err := os.ReadFile(path)
			require.NoError(t, err)
			assert.Equal(t, before, after, "a refused username must not touch the file")

			store, err := NewStore(path, basicauth.ServerConfig{})
			require.NoError(t, err)
			ok, err := store.Authenticate(testUser, "real-password")
			require.NoError(t, err)
			assert.True(t, ok)
		})
	}
}

// TestStore_AcceptsCommentsWrittenByHand checks that the store and
// basic.LoadBasicAuthFromFile agree on what a valid file is: a comment or an
// indented entry added with an editor must not take the store offline.
func TestStore_AcceptsCommentsWrittenByHand(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "htpasswd")
	pair, err := basicauth.NewBasicAuthPairWithPlainPassword(testUser, "pw")
	require.NoError(t, err)
	content := "# managed by hand\n  " + testUser + ":" + pair.HashedPassword + "\n\n"
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))

	store, err := NewStore(path, basicauth.ServerConfig{})
	require.NoError(t, err)
	ok, err := store.Authenticate(testUser, "pw")
	require.NoError(t, err)
	assert.True(t, ok)

	_, err = basicauth.LoadBasicAuthFromFile(path)
	assert.NoError(t, err)
}
