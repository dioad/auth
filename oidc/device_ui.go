package oidc

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/cli/browser"
	"github.com/mdp/qrterminal/v3"
	"golang.org/x/oauth2"
	"golang.org/x/term"
)

// BrowserMode says whether a device code UI opens the verification page in the
// user's browser.
type BrowserMode int

const (
	// BrowserOff never opens a browser. It is the default, so a caller that
	// wants a browser opted in.
	BrowserOff BrowserMode = iota

	// BrowserAuto opens the verification page when a person is at this
	// machine: an interactive terminal, not an SSH session, container or
	// headless Linux. Anywhere else it only prints the link.
	BrowserAuto
)

// Environment describes the machine a device code UI runs on, for deciding
// whether opening a browser makes sense. Each field has a default, so the zero
// value describes the real machine.
type Environment struct {
	// GOOS is the operating system. Empty means runtime.GOOS.
	GOOS string

	// Getenv reads an environment variable. Nil means os.Getenv.
	Getenv func(key string) string

	// Exists reports whether a path exists. Nil checks the real filesystem.
	Exists func(path string) bool

	// IsTerminal reports whether f is an interactive terminal. Nil uses
	// golang.org/x/term.
	IsTerminal func(f *os.File) bool
}

// containerMarkers are files the common container runtimes create.
var containerMarkers = []string{"/.dockerenv", "/run/.containerenv"}

// sshVariables are set by sshd for the session's processes.
var sshVariables = []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"}

// BrowserUnavailableReason returns why a browser should not be opened on this
// machine, or an empty string when one can be. The reasons are short phrases
// for a log line.
func (e Environment) BrowserUnavailableReason() string {
	if !e.isTerminal(os.Stdin) || !e.isTerminal(os.Stdout) {
		return "not an interactive terminal"
	}
	for _, name := range sshVariables {
		if e.getenv(name) != "" {
			return "remote SSH session"
		}
	}
	if e.getenv("KUBERNETES_SERVICE_HOST") != "" {
		return "running in a container"
	}
	if slices.ContainsFunc(containerMarkers, e.exists) {
		return "running in a container"
	}
	if e.goos() == "linux" && e.getenv("WSL_DISTRO_NAME") == "" &&
		e.getenv("DISPLAY") == "" && e.getenv("WAYLAND_DISPLAY") == "" {
		return "no display available"
	}

	return ""
}

func (e Environment) goos() string {
	if e.GOOS != "" {
		return e.GOOS
	}

	return runtime.GOOS
}

func (e Environment) getenv(key string) string {
	if e.Getenv != nil {
		return e.Getenv(key)
	}

	return os.Getenv(key)
}

func (e Environment) exists(path string) bool {
	if e.Exists != nil {
		return e.Exists(path)
	}
	_, err := os.Stat(path)

	return err == nil
}

func (e Environment) isTerminal(f *os.File) bool {
	if e.IsTerminal != nil {
		return e.IsTerminal(f)
	}

	return term.IsTerminal(int(f.Fd()))
}

// DeviceCodeUIOption configures NewDeviceCodeUI.
type DeviceCodeUIOption func(*deviceCodeUI)

// WithOutput sends the instructions to w instead of standard output.
func WithOutput(w io.Writer) DeviceCodeUIOption {
	return func(u *deviceCodeUI) { u.out = w }
}

// TextQRRenderer draws content as a QR code made of text on w, which is the
// output the instructions are written to. It cannot produce an image; QRCodePNG
// does that.
type TextQRRenderer func(w io.Writer, content string) error

// TerminalQRRenderer is a TextQRRenderer of half-block characters, which take
// half the height of a full-block drawing and work on any text output.
func TerminalQRRenderer(w io.Writer, content string) error {
	qrterminal.GenerateHalfBlock(content, qrterminal.L, w)

	return nil
}

// WithQRCode draws the verification link as a QR code with TerminalQRRenderer,
// for scanning with a phone, or not at all.
func WithQRCode(enabled bool) DeviceCodeUIOption {
	return func(u *deviceCodeUI) {
		u.qr = nil
		if enabled {
			u.qr = TerminalQRRenderer
		}
	}
}

// WithTextQRRenderer draws the verification link as a QR code with render
// instead of TerminalQRRenderer, for a text output that is not a terminal,
// such as an HTML or SVG fragment.
func WithTextQRRenderer(render TextQRRenderer) DeviceCodeUIOption {
	return func(u *deviceCodeUI) { u.qr = render }
}

// WithBrowser sets whether the verification page is opened in a browser.
func WithBrowser(mode BrowserMode) DeviceCodeUIOption {
	return func(u *deviceCodeUI) { u.browser = mode }
}

// WithBrowserOpener replaces the function that opens a URL, which is
// github.com/cli/browser's OpenURL by default.
func WithBrowserOpener(open func(url string) error) DeviceCodeUIOption {
	return func(u *deviceCodeUI) { u.open = open }
}

// WithEnvironment replaces the description of the machine used to decide
// whether to open a browser.
func WithEnvironment(env Environment) DeviceCodeUIOption {
	return func(u *deviceCodeUI) { u.env = env }
}

type deviceCodeUI struct {
	out     io.Writer
	qr      TextQRRenderer
	browser BrowserMode
	open    func(url string) error
	env     Environment
}

// NewDeviceCodeUI returns a DeviceCodeUI that prints the verification link, and
// the code when the link does not embed it, then optionally draws a QR code and
// opens a browser. Used with no options it prints exactly what
// DeviceCodeUIConsoleText does.
//
// A browser is opened only for a link that is https, or http to the local
// machine, with no user information and the host the provider named, because
// the link comes from the provider's response. Failing to open one is reported
// on the output and is not an error: the flow carries on with the printed link.
func NewDeviceCodeUI(opts ...DeviceCodeUIOption) DeviceCodeUI {
	u := &deviceCodeUI{out: os.Stdout, open: browser.OpenURL}
	for _, opt := range opts {
		opt(u)
	}

	return u.show
}

func (u *deviceCodeUI) show(deviceCode *oauth2.DeviceAuthResponse) error {
	if deviceCode.VerificationURIComplete == "" {
		if _, err := fmt.Fprintf(u.out, "Go to %v and enter code %v\n", deviceCode.VerificationURI, deviceCode.UserCode); err != nil {
			return fmt.Errorf("writing device code instructions: %w", err)
		}
	} else if _, err := fmt.Fprintf(u.out, "Go to %v\n", deviceCode.VerificationURIComplete); err != nil {
		return fmt.Errorf("writing device code instructions: %w", err)
	}

	if u.qr != nil {
		if err := u.qr(u.out, firstNonEmpty(deviceCode.VerificationURIComplete, deviceCode.VerificationURI)); err != nil {
			return fmt.Errorf("drawing QR code: %w", err)
		}
	}
	u.openBrowser(deviceCode)

	return nil
}

func (u *deviceCodeUI) openBrowser(deviceCode *oauth2.DeviceAuthResponse) {
	if u.browser != BrowserAuto || u.env.BrowserUnavailableReason() != "" {
		return
	}

	target, err := verificationURL(deviceCode)
	if err != nil {
		_, _ = fmt.Fprintf(u.out, "Not opening a browser: %v\n", err)

		return
	}
	if err := u.open(target); err != nil {
		_, _ = fmt.Fprintf(u.out, "Could not open a browser; use the link above\n")

		return
	}
	_, _ = fmt.Fprintln(u.out, "Opening your browser...")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}

	return ""
}

// verificationURL returns the link to open for deviceCode: the one with the
// code embedded when the provider gave one, otherwise the plain verification
// address. It refuses anything but https, or http to the local machine, a link
// with user information, and a prefilled link on a different host than the
// verification address.
func verificationURL(deviceCode *oauth2.DeviceAuthResponse) (string, error) {
	target := firstNonEmpty(deviceCode.VerificationURIComplete, deviceCode.VerificationURI)
	parsed, err := url.Parse(target)
	if err != nil || parsed.Hostname() == "" {
		return "", errors.New("the verification link is not a valid address")
	}
	if parsed.User != nil {
		return "", errors.New("the verification link contains user information")
	}
	if !allowedScheme(parsed) {
		return "", fmt.Errorf("the verification link uses %q, not https", parsed.Scheme)
	}
	if deviceCode.VerificationURI == "" || deviceCode.VerificationURIComplete == "" {
		return target, nil
	}

	base, err := url.Parse(deviceCode.VerificationURI)
	if err != nil || !strings.EqualFold(base.Host, parsed.Host) {
		return "", errors.New("the prefilled verification link is on a different host than the verification address")
	}

	return target, nil
}

// allowedScheme accepts https, and http only to this machine for a provider
// running locally.
func allowedScheme(u *url.URL) bool {
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}

	return false
}
