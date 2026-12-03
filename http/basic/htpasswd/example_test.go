package htpasswd_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dioad/auth/http/basic"
	"github.com/dioad/auth/http/basic/htpasswd"
)

// A service creates its first account once, however many writers race, and
// then authenticates against the file it wrote.
func ExampleCreateFirstAccount() {
	dir, _ := os.MkdirTemp("", "htpasswd-example")
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "htpasswd")

	fmt.Println(htpasswd.CreateFirstAccount(path, "admin", "correct-horse-battery-staple"))
	fmt.Println(errors.Is(htpasswd.CreateFirstAccount(path, "intruder", "another-password"), htpasswd.ErrAccountAlreadyExists))

	accounts, _ := basic.LoadBasicAuthFromFile(path)
	ok, _ := accounts.Authenticate("admin", "correct-horse-battery-staple")
	fmt.Println(ok, accounts.UserExists("intruder"))
	// Output:
	// <nil>
	// true
	// true false
}

// A Store keeps a running server's credentials in step with the file, so an
// account created while the server runs can sign in at once.
func ExampleStore() {
	dir, _ := os.MkdirTemp("", "htpasswd-example")
	defer func() { _ = os.RemoveAll(dir) }()

	store, _ := htpasswd.NewStore(filepath.Join(dir, "htpasswd"), basic.ServerConfig{})
	fmt.Println(store.HasUsers())

	_ = store.CreateFirstAccount("admin", "correct-horse-battery-staple")
	ok, _ := store.Authenticate("admin", "correct-horse-battery-staple")
	fmt.Println(store.HasUsers(), ok)
	// Output:
	// false
	// true true
}
