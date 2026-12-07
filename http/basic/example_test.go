package basic_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/auth/http/basic"
)

// ExampleHandler_Wrap protects a handler with HTTP Basic authentication
// against an htpasswd-style credentials file. The handler behind it reads the
// signed-in user from the request context.
func ExampleHandler_Wrap() {
	dir, err := os.MkdirTemp("", "basic-example")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()

	authMap := basic.AuthMap{}
	if err := authMap.AddUserWithPlainPassword("alice", "correct-horse"); err != nil {
		fmt.Println(err)
		return
	}
	path := filepath.Join(dir, "htpasswd")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := basic.WriteAuthMap(f, authMap); err != nil {
		fmt.Println(err)
		return
	}
	_ = f.Close()

	handler, err := basic.NewHandler(basic.ServerConfig{HTPasswdFile: path, Realm: "Example"})
	if err != nil {
		fmt.Println(err)
		return
	}
	api := handler.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _ := authctx.AuthenticatedPrincipalFromContext(r.Context())
		_, _ = fmt.Fprintf(w, "hello %s", user)
	}))

	for _, password := range []string{"correct-horse", "wrong"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.SetBasicAuth("alice", password)
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		fmt.Println(rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
	}
	// Output:
	// 200  hello alice
	// 401 Basic realm="Example" Unauthorized
}

// ExampleClientAuth_Transport sends each request the netrc credentials for its
// own host, and none to a host the netrc file does not name.
func ExampleClientAuth_Transport() {
	dir, err := os.MkdirTemp("", "netrc-example")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()

	netrc := filepath.Join(dir, ".netrc")
	content := "machine 127.0.0.1\nlogin alice\npassword alice-secret\n"
	if err := os.WriteFile(netrc, []byte(content), 0o600); err != nil {
		fmt.Println(err)
		return
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _, ok := r.BasicAuth()
		_, _ = fmt.Fprintf(w, "credentials=%t user=%q", ok, user)
	}))
	defer server.Close()

	auth := &basic.ClientAuth{Config: basic.ClientConfig{NetRCFile: netrc}}
	client := &http.Client{Transport: auth.Transport(nil)}

	for _, host := range []string{"127.0.0.1", "localhost"} {
		_, port, _ := strings.Cut(server.Listener.Addr().String(), ":")
		resp, err := client.Get("http://" + host + ":" + port + "/")
		if err != nil {
			fmt.Println(err)
			return
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		fmt.Println(host, string(body))
	}
	// Output:
	// 127.0.0.1 credentials=true user="alice"
	// localhost credentials=false user=""
}
