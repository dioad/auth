package oidc

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"golang.org/x/oauth2"
)

// Sentinel errors returned by ValidateIDToken, in addition to the errors of
// ValidateToken.
var (
	// ErrNonceMismatch is returned when an ID token's nonce is missing or does
	// not match the nonce sent in the authorization request.
	ErrNonceMismatch = errors.New("id token nonce mismatch")
	// ErrAuthorizedPartyMismatch is returned when an ID token's azp claim is
	// present but is not the client, or is missing from a token with several
	// audiences.
	ErrAuthorizedPartyMismatch = errors.New("id token authorized party mismatch")
)

const (
	pkceChallengeMethodS256 = "S256"
	nonceBytes              = 16
)

// NewPKCE returns a fresh PKCE code verifier and its S256 code challenge
// (RFC 7636). Pass the challenge to WithPKCE on the authorization request and
// keep the verifier, secret, to pass to WithCodeVerifier when redeeming the code.
func NewPKCE() (verifier, challenge string) {
	verifier = oauth2.GenerateVerifier()
	return verifier, oauth2.S256ChallengeFromVerifier(verifier)
}

// NewNonce returns a random 128-bit nonce for WithNonce, encoded as
// unpadded base64url.
func NewNonce() (string, error) {
	b := make([]byte, nonceBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// WithPKCE adds an S256 code challenge to an authorization request, when
// challenge is non-empty. Use it with AuthorizationCodeRedirectFlow.
func WithPKCE(challenge string) RequestOpt {
	return func(v url.Values) {
		if challenge != "" {
			v.Set("code_challenge", challenge)
			v.Set("code_challenge_method", pkceChallengeMethodS256)
		}
	}
}

// WithCodeVerifier adds the PKCE code verifier to a token request, when
// verifier is non-empty. Use it with AuthorizationCodeToken.
func WithCodeVerifier(verifier string) RequestOpt {
	return func(v url.Values) {
		if verifier != "" {
			v.Set("code_verifier", verifier)
		}
	}
}

// WithNonce adds an OpenID Connect nonce to an authorization request, when
// nonce is non-empty. Pass the same value to ValidateIDToken.
func WithNonce(nonce string) RequestOpt {
	return func(v url.Values) {
		if nonce != "" {
			v.Set("nonce", nonce)
		}
	}
}

// ValidateIDToken validates idToken as ValidateToken does, with audience as the
// only accepted audience (an empty audience means this Client's ID), and also
// checks the claims that bind it to the authorization request:
//
//   - nonce: when nonce is non-empty, the token must carry exactly that nonce.
//     Pass the value sent with WithNonce; an empty nonce skips the check.
//   - azp: when present it must equal audience, and a token with several
//     audiences must carry it.
//
// It returns the verified claims, decoded without loss of their JSON types, so
// callers can read provider-specific claims such as a principal identifier.
func (c *Client) ValidateIDToken(ctx context.Context, idToken, audience, nonce string) (map[string]any, error) {
	if audience == "" {
		audience = c.clientID
	}
	if audience == "" {
		return nil, errors.New("audience is required to validate an id token")
	}

	if _, err := c.ValidateToken(ctx, idToken, []string{audience}); err != nil {
		return nil, err
	}

	claims, err := verifiedClaims(idToken)
	if err != nil {
		return nil, err
	}

	if nonce != "" {
		got, _ := claims["nonce"].(string)
		if subtle.ConstantTimeCompare([]byte(got), []byte(nonce)) != 1 {
			return nil, ErrNonceMismatch
		}
	}

	if err := checkAuthorizedParty(claims, audience); err != nil {
		return nil, err
	}

	return claims, nil
}

// verifiedClaims decodes the payload of a JWT whose signature has already been
// verified.
func verifiedClaims(token string) (map[string]any, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected 3 segments, got %d", ErrInvalidToken, len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: decoding payload: %w", ErrInvalidToken, err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidClaims, err)
	}
	return claims, nil
}

func checkAuthorizedParty(claims map[string]any, audience string) error {
	azp, present := claims["azp"]
	if present {
		got, ok := azp.(string)
		if !ok || got != audience {
			return ErrAuthorizedPartyMismatch
		}
		return nil
	}

	// A token for one audience needs no azp; one for several must say which of
	// them it was issued to.
	if auds, ok := claims["aud"].([]any); ok && len(auds) > 1 {
		return ErrAuthorizedPartyMismatch
	}
	return nil
}
