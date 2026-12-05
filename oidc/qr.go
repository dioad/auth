package oidc

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"strings"

	"rsc.io/qr"
)

const (
	// qrModuleSize is the width in pixels of one QR module, large enough to
	// scan from a screen across a desk.
	qrModuleSize = 8

	// qrQuietZone is the number of blank modules drawn around the code, the
	// QR specification's recommended minimum. Without it some scanners fail
	// to lock onto the code.
	qrQuietZone = 4
)

// encodeQR encodes content at the error-correction level the image renderers
// share.
func encodeQR(content string) (*qr.Code, error) {
	if content == "" {
		return nil, errors.New("nothing to encode as a QR code")
	}
	code, err := qr.Encode(content, qr.M)
	if err != nil {
		return nil, fmt.Errorf("encoding QR code: %w", err)
	}

	return code, nil
}

// QRCodeSVG returns content as a black-and-white QR code SVG with a quiet zone,
// for a page that shows the code inline or scaled to any size. Each row's dark
// modules are drawn as runs in one path, so the image stays small.
func QRCodeSVG(content string) ([]byte, error) {
	code, err := encodeQR(content)
	if err != nil {
		return nil, err
	}

	size := code.Size + 2*qrQuietZone
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %[1]d %[1]d" shape-rendering="crispEdges" role="img" aria-label="QR code">`, size)
	fmt.Fprintf(&b, `<rect width="%[1]d" height="%[1]d" fill="#fff"/><path fill="#000" d="`, size)
	for y := range code.Size {
		for x := 0; x < code.Size; x++ {
			if !code.Black(x, y) {
				continue
			}
			run := 1
			for x+run < code.Size && code.Black(x+run, y) {
				run++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1h-%dz", x+qrQuietZone, y+qrQuietZone, run, run)
			x += run
		}
	}
	b.WriteString(`"/></svg>`)

	return []byte(b.String()), nil
}

// QRCodePNG returns content as a black-and-white QR code PNG with a quiet zone,
// for a page or API that shows the code as an image. It uses only the standard
// library's image packages to draw, so it adds no graphics dependencies.
func QRCodePNG(content string) ([]byte, error) {
	code, err := encodeQR(content)
	if err != nil {
		return nil, err
	}

	size := (code.Size + 2*qrQuietZone) * qrModuleSize
	img := image.NewGray(image.Rect(0, 0, size, size))
	for i := range img.Pix {
		img.Pix[i] = 0xff
	}
	for y := range code.Size {
		for x := range code.Size {
			if !code.Black(x, y) {
				continue
			}
			x0, y0 := (x+qrQuietZone)*qrModuleSize, (y+qrQuietZone)*qrModuleSize
			for dy := range qrModuleSize {
				for dx := range qrModuleSize {
					img.SetGray(x0+dx, y0+dy, color.Gray{Y: 0x00})
				}
			}
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("encoding QR code image: %w", err)
	}

	return buf.Bytes(), nil
}
