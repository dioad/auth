package oidc_test

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"rsc.io/qr"

	"github.com/dioad/auth/oidc"
)

// scan decodes the QR code in img the way a phone would.
func scan(t *testing.T, img image.Image) string {
	t.Helper()
	bitmap, err := gozxing.NewBinaryBitmapFromImage(img)
	require.NoError(t, err)
	result, err := qrcode.NewQRCodeReader().Decode(bitmap, nil)
	require.NoError(t, err, "the image does not scan as a QR code")

	return result.GetText()
}

var svgRun = regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-\d+z`)

// rasterize draws the dark runs of an SVG made by QRCodeSVG onto a white
// image, so the same scanner can read it.
func rasterize(t *testing.T, svg string) image.Image {
	t.Helper()
	viewBox := regexp.MustCompile(`viewBox="0 0 (\d+) \d+"`).FindStringSubmatch(svg)
	require.Len(t, viewBox, 2, "the SVG has a viewBox")
	size, err := strconv.Atoi(viewBox[1])
	require.NoError(t, err)

	const scale = 8
	img := image.NewGray(image.Rect(0, 0, size*scale, size*scale))
	for i := range img.Pix {
		img.Pix[i] = 0xff
	}
	for _, m := range svgRun.FindAllStringSubmatch(svg, -1) {
		x, _ := strconv.Atoi(m[1])
		y, _ := strconv.Atoi(m[2])
		width, _ := strconv.Atoi(m[3])
		for py := y * scale; py < (y+1)*scale; py++ {
			for px := x * scale; px < (x+width)*scale; px++ {
				img.SetGray(px, py, color.Gray{})
			}
		}
	}

	return img
}

// assertDrawsTheEncodedModules checks that every module of the image, which is
// drawn eight pixels to a module inside a four-module quiet zone, is dark where
// the encoder says it is. A scanner alone would not catch a few wrong modules,
// because the code's error correction hides them.
func assertDrawsTheEncodedModules(t *testing.T, img image.Image, content string) {
	t.Helper()
	code, err := qr.Encode(content, qr.M)
	require.NoError(t, err)
	const module, quiet = 8, 4
	want := (code.Size + 2*quiet) * module
	require.Equal(t, image.Rect(0, 0, want, want), img.Bounds())

	for y := range code.Size + 2*quiet {
		for x := range code.Size + 2*quiet {
			dark := x >= quiet && y >= quiet && x < code.Size+quiet && y < code.Size+quiet && code.Black(x-quiet, y-quiet)
			r, _, _, _ := img.At(x*module+module/2, y*module+module/2).RGBA()
			require.Equal(t, dark, r == 0, "module (%d,%d)", x-quiet, y-quiet)
		}
	}
}

var qrContents = map[string]string{
	"a short link":               "https://login.example.com/device",
	"a link with the code in it": "https://login.example.com/device?user_code=ABCD-EFGH",
	"a long link":                "https://login.example.com/realms/dioad-labs/device?user_code=ABCD-EFGH&client_id=connect-cli&" + strings.Repeat("x", 200),
}

func TestQRCodePNG_ScansBackToTheContent(t *testing.T) {
	t.Parallel()

	for name, content := range qrContents {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			data, err := oidc.QRCodePNG(content)

			require.NoError(t, err)
			img, err := png.Decode(bytes.NewReader(data))
			require.NoError(t, err)
			assertDrawsTheEncodedModules(t, img, content)
			assert.Equal(t, content, scan(t, img))
		})
	}
}

func TestQRCodeSVG_ScansBackToTheContent(t *testing.T) {
	t.Parallel()

	for name, content := range qrContents {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			data, err := oidc.QRCodeSVG(content)

			require.NoError(t, err)
			svg := string(data)
			assert.True(t, strings.HasPrefix(svg, "<svg ") && strings.HasSuffix(svg, "</svg>"))
			img := rasterize(t, svg)
			assertDrawsTheEncodedModules(t, img, content)
			assert.Equal(t, content, scan(t, img))
		})
	}
}

func TestQRCode_RefuseWhatTheyCannotDraw(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{name: "nothing to encode", wantErr: "nothing to encode"},
		{name: "more than a QR code holds", content: strings.Repeat("x", 5000), wantErr: "encoding QR code"},
	}
	for _, tt := range tests {
		for format, draw := range map[string]func(string) ([]byte, error){"PNG": oidc.QRCodePNG, "SVG": oidc.QRCodeSVG} {
			t.Run(format+" "+tt.name, func(t *testing.T) {
				t.Parallel()

				_, err := draw(tt.content)

				require.ErrorContains(t, err, tt.wantErr)
			})
		}
	}
}
