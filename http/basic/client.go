package basic

import "net/http"

// RoundTripper adds fixed HTTP Basic credentials to a copy of every request
// before delegating to Base (or http.DefaultTransport if Base is nil). Use
// ClientAuth.Transport for credentials chosen per host from a netrc file.
type RoundTripper struct {
	Username string
	Password string
	Base     http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (t *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.Username != "" && t.Password != "" {
		req = req.Clone(req.Context())
		req.SetBasicAuth(t.Username, t.Password)
	}

	if t.Base == nil {
		return http.DefaultTransport.RoundTrip(req)
	}

	return t.Base.RoundTrip(req)
}
