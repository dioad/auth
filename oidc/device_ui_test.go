package oidc_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/dioad/auth/oidc"
)

func envOf(vars map[string]string) func(string) string {
	return func(key string) string { return vars[key] }
}

func terminal(*os.File) bool { return true }

// person is a machine with someone at it: a terminal, a display, no SSH or
// container.
func person(goos string, vars map[string]string) oidc.Environment {
	return oidc.Environment{
		GOOS:       goos,
		Getenv:     envOf(vars),
		Exists:     func(string) bool { return false },
		IsTerminal: terminal,
	}
}

func TestEnvironment_BrowserUnavailableReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		env  oidc.Environment
		want string
	}{
		{name: "a macOS terminal", env: person("darwin", nil)},
		{name: "a Linux terminal with a display", env: person("linux", map[string]string{"DISPLAY": ":0"})},
		{name: "a Wayland session", env: person("linux", map[string]string{"WAYLAND_DISPLAY": "wayland-0"})},
		{name: "Windows Subsystem for Linux has no display variable", env: person("linux", map[string]string{"WSL_DISTRO_NAME": "Ubuntu"})},
		{name: "Linux without a display", env: person("linux", nil), want: "no display available"},
		{name: "an SSH session", env: person("darwin", map[string]string{"SSH_CONNECTION": "10.0.0.1 1 10.0.0.2 22"}), want: "remote SSH session"},
		{name: "an SSH terminal", env: person("darwin", map[string]string{"SSH_TTY": "/dev/pts/1"}), want: "remote SSH session"},
		{name: "Kubernetes", env: person("linux", map[string]string{"DISPLAY": ":0", "KUBERNETES_SERVICE_HOST": "10.0.0.1"}), want: "running in a container"},
		{
			name: "a Docker container",
			env: oidc.Environment{
				GOOS: "linux", Getenv: envOf(map[string]string{"DISPLAY": ":0"}), IsTerminal: terminal,
				Exists: func(path string) bool { return path == "/.dockerenv" },
			},
			want: "running in a container",
		},
		{
			name: "a Podman container",
			env: oidc.Environment{
				GOOS: "linux", Getenv: envOf(map[string]string{"DISPLAY": ":0"}), IsTerminal: terminal,
				Exists: func(path string) bool { return path == "/run/.containerenv" },
			},
			want: "running in a container",
		},
		{
			name: "output that is not a terminal",
			env: oidc.Environment{
				GOOS: "darwin", Getenv: envOf(nil), Exists: func(string) bool { return false },
				IsTerminal: func(f *os.File) bool { return f != os.Stdout },
			},
			want: "not an interactive terminal",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			assert.Equal(t, tt.want, tt.env.BrowserUnavailableReason())
		})
	}
}

func deviceCode(complete string) *oauth2.DeviceAuthResponse {
	return &oauth2.DeviceAuthResponse{
		DeviceCode:              "device",
		UserCode:                "ABCD-EFGH",
		VerificationURI:         "https://login.example.com/device",
		VerificationURIComplete: complete,
	}
}

func TestNewDeviceCodeUI_PrintsWhatTheConsoleTextDoes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		code *oauth2.DeviceAuthResponse
		want string
	}{
		{name: "a link with the code in it", code: deviceCode("https://login.example.com/device?user_code=ABCD-EFGH"), want: "Go to https://login.example.com/device?user_code=ABCD-EFGH\n"},
		{name: "a link and a code to type", code: deviceCode(""), want: "Go to https://login.example.com/device and enter code ABCD-EFGH\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer

			require.NoError(t, oidc.NewDeviceCodeUI(oidc.WithOutput(&out))(tt.code))

			assert.Equal(t, tt.want, out.String())
		})
	}
}

func TestNewDeviceCodeUI_DrawsAQRCodeOnRequest(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer

	require.NoError(t, oidc.NewDeviceCodeUI(oidc.WithOutput(&out), oidc.WithQRCode(true))(deviceCode("https://login.example.com/device?user_code=ABCD-EFGH")))

	assert.Contains(t, out.String(), "Go to https://login.example.com/device?user_code=ABCD-EFGH\n")
	assert.Contains(t, out.String(), "█", "a block character of the drawing")
}

func TestNewDeviceCodeUI_DrawsTheQRCodeWithTheRendererItIsGiven(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	link := "https://login.example.com/device?user_code=ABCD-EFGH"

	err := oidc.NewDeviceCodeUI(oidc.WithOutput(&out), oidc.WithTextQRRenderer(func(w io.Writer, content string) error {
		_, err := fmt.Fprintf(w, "[qr of %s]\n", content)

		return err
	}))(deviceCode(link))

	require.NoError(t, err)
	assert.Equal(t, "Go to "+link+"\n[qr of "+link+"]\n", out.String())
}

func TestNewDeviceCodeUI_ReportsARendererThatFails(t *testing.T) {
	t.Parallel()

	err := oidc.NewDeviceCodeUI(oidc.WithOutput(&bytes.Buffer{}), oidc.WithTextQRRenderer(func(io.Writer, string) error {
		return errors.New("no room")
	}))(deviceCode(""))

	require.ErrorContains(t, err, "drawing QR code: no room")
}

func TestNewDeviceCodeUI_QRCodeCanBeTurnedOffAgain(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer

	require.NoError(t, oidc.NewDeviceCodeUI(oidc.WithOutput(&out), oidc.WithQRCode(true), oidc.WithQRCode(false))(deviceCode("")))

	assert.Equal(t, "Go to https://login.example.com/device and enter code ABCD-EFGH\n", out.String())
}

type opened struct{ urls []string }

func (o *opened) open(url string) error {
	o.urls = append(o.urls, url)

	return nil
}

func TestNewDeviceCodeUI_OpensTheBrowserOnlyWhenAPersonIsThere(t *testing.T) {
	t.Parallel()
	link := "https://login.example.com/device?user_code=ABCD-EFGH"

	tests := []struct {
		name     string
		mode     oidc.BrowserMode
		env      oidc.Environment
		code     *oauth2.DeviceAuthResponse
		wantOpen []string
	}{
		{name: "automatic on a desktop", mode: oidc.BrowserAuto, env: person("darwin", nil), code: deviceCode(link), wantOpen: []string{link}},
		{name: "the plain address when the code is typed", mode: oidc.BrowserAuto, env: person("darwin", nil), code: deviceCode(""), wantOpen: []string{"https://login.example.com/device"}},
		{name: "off by default", mode: oidc.BrowserOff, env: person("darwin", nil), code: deviceCode(link)},
		{name: "not over SSH", mode: oidc.BrowserAuto, env: person("darwin", map[string]string{"SSH_CONNECTION": "x"}), code: deviceCode(link)},
		{name: "not on Linux without a display", mode: oidc.BrowserAuto, env: person("linux", nil), code: deviceCode(link)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			var browser opened

			err := oidc.NewDeviceCodeUI(oidc.WithOutput(&out), oidc.WithBrowser(tt.mode), oidc.WithEnvironment(tt.env), oidc.WithBrowserOpener(browser.open))(tt.code)

			require.NoError(t, err)
			assert.Equal(t, tt.wantOpen, browser.urls)
			assert.Contains(t, out.String(), "Go to ", "the link is always printed")
		})
	}
}

func TestNewDeviceCodeUI_RefusesToOpenAnUntrustedLink(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		code *oauth2.DeviceAuthResponse
	}{
		{name: "plain http to another host", code: &oauth2.DeviceAuthResponse{VerificationURI: "http://login.example.com/device"}},
		{name: "a file link", code: &oauth2.DeviceAuthResponse{VerificationURI: "file:///etc/passwd"}},
		{name: "a script link", code: &oauth2.DeviceAuthResponse{VerificationURI: "javascript:alert(1)"}},
		{name: "user information", code: &oauth2.DeviceAuthResponse{VerificationURI: "https://user:pass@login.example.com/device"}},
		{name: "no host", code: &oauth2.DeviceAuthResponse{VerificationURI: "https:///device"}},
		{
			name: "a prefilled link on another host",
			code: &oauth2.DeviceAuthResponse{
				VerificationURI:         "https://login.example.com/device",
				VerificationURIComplete: "https://elsewhere.example.net/device?user_code=ABCD-EFGH",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var out bytes.Buffer
			var browser opened

			err := oidc.NewDeviceCodeUI(oidc.WithOutput(&out), oidc.WithBrowser(oidc.BrowserAuto), oidc.WithEnvironment(person("darwin", nil)), oidc.WithBrowserOpener(browser.open))(tt.code)

			require.NoError(t, err, "the flow carries on with the printed link")
			assert.Empty(t, browser.urls)
			assert.Contains(t, out.String(), "Not opening a browser")
		})
	}
}

func TestNewDeviceCodeUI_AllowsAProviderOnThisMachine(t *testing.T) {
	t.Parallel()
	var browser opened

	err := oidc.NewDeviceCodeUI(oidc.WithOutput(&bytes.Buffer{}), oidc.WithBrowser(oidc.BrowserAuto), oidc.WithEnvironment(person("darwin", nil)), oidc.WithBrowserOpener(browser.open))(
		&oauth2.DeviceAuthResponse{VerificationURI: "http://localhost:8080/device"})

	require.NoError(t, err)
	assert.Equal(t, []string{"http://localhost:8080/device"}, browser.urls)
}

func TestNewDeviceCodeUI_ABrowserThatWillNotOpenIsNotAnError(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer

	err := oidc.NewDeviceCodeUI(
		oidc.WithOutput(&out), oidc.WithBrowser(oidc.BrowserAuto), oidc.WithEnvironment(person("darwin", nil)),
		oidc.WithBrowserOpener(func(string) error { return errors.New("no browser installed") }),
	)(deviceCode("https://login.example.com/device?user_code=ABCD-EFGH"))

	require.NoError(t, err)
	assert.Contains(t, out.String(), "Could not open a browser; use the link above")
}

func ExampleNewDeviceCodeUI() {
	ui := oidc.NewDeviceCodeUI(oidc.WithOutput(os.Stdout))

	_ = ui(&oauth2.DeviceAuthResponse{
		UserCode:        "ABCD-EFGH",
		VerificationURI: "https://login.example.com/device",
	})

	fmt.Println("waiting for sign-in")
	// Output:
	// Go to https://login.example.com/device and enter code ABCD-EFGH
	// waiting for sign-in
}
