package formauth_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"

	"github.com/dioad/auth/http/basic"
	"github.com/dioad/auth/http/basic/htpasswd"
	"github.com/dioad/auth/http/formauth"
)

// A browser with no session is sent to the sign-in form; a script that cannot
// follow redirects gets a 401 that carries no Basic challenge, so no credential
// dialog opens.
func ExampleHandler_Middleware() {
	dir, _ := os.MkdirTemp("", "formauth-example")
	defer func() { _ = os.RemoveAll(dir) }()
	store, _ := htpasswd.NewStore(filepath.Join(dir, "htpasswd"), basic.ServerConfig{})
	_ = store.CreateFirstAccount("admin", "correct-horse-battery-staple")

	forms := formauth.New(store, formauth.Config{Title: "Acme", HomePath: "/console/"})
	protected := forms.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("console"))
	}))

	page := httptest.NewRequest(http.MethodGet, "/console/", nil)
	page.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, page)
	fmt.Println(rec.Code, rec.Header().Get("Location"))

	api := httptest.NewRequest(http.MethodGet, "/api/things", nil)
	rec = httptest.NewRecorder()
	protected.ServeHTTP(rec, api)
	fmt.Println(rec.Code, rec.Header().Get("WWW-Authenticate") == "")
	// Output:
	// 303 /login
	// 401 true
}
