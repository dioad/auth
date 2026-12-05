package oidc

import "golang.org/x/oauth2"

// DeviceCodeUI presents a device authorization code to the user during the
// OAuth2 Device Authorization Grant flow.
type DeviceCodeUI func(deviceCode *oauth2.DeviceAuthResponse) error

// DeviceCodeUIConsoleQR prints deviceCode's verification link, and draws it as
// a QR code beneath, on standard output. It is NewDeviceCodeUI with a QR code.
func DeviceCodeUIConsoleQR(deviceCode *oauth2.DeviceAuthResponse) error {
	return NewDeviceCodeUI(WithQRCode(true))(deviceCode)
}

// DeviceCodeUIConsoleText prints deviceCode's verification URI (and code, if
// the URI doesn't already embed it) to stdout.
func DeviceCodeUIConsoleText(deviceCode *oauth2.DeviceAuthResponse) error {
	return NewDeviceCodeUI()(deviceCode)
}
