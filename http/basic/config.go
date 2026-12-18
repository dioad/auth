package basic

import "github.com/dioad/util"

// ClientConfig configures HTTP Basic credentials for an outgoing client,
// either directly (User/Password) or via a netrc file.
type ClientConfig struct {
	// https://everything.curl.dev/usingcurl/netrc
	//
	// machine connect.lab.dioad.net
	// login blah
	// password blah
	NetRCFile string            `desc:"path to a netrc file holding the credentials" mapstructure:"netrc-file"`
	User      string            `desc:"user name"                                    mapstructure:"user"`
	Password  util.MaskedString `desc:"password"                                     mapstructure:"password"`
}

// ServerConfig configures HTTP Basic authentication for a server.
type ServerConfig struct {
	AllowInsecureHTTP bool     `desc:"allow basic authentication over plain HTTP, for local development only" mapstructure:"allow-insecure-http"`
	HTPasswdFile      string   `desc:"path to an htpasswd file of accepted credentials"                       mapstructure:"htpasswd-file"`
	Users             []string `desc:"accepted credentials as user:hash entries"                              mapstructure:"users"`
	Realm             string   `desc:"realm sent in the authentication challenge"                             mapstructure:"realm"`
	// Throttle limits failed logins per client address. It is enabled by
	// default; see ThrottleConfig for the limits.
	Throttle ThrottleConfig `mapstructure:"throttle"`
}
