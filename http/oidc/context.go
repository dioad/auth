package oidc

import (
	"context"

	"github.com/markbates/goth"
)

type oidcUserContext struct{}

// ContextWithOIDCUserInfo returns a new context with the provided OIDC user info.
func ContextWithOIDCUserInfo(ctx context.Context, userInfo *goth.User) context.Context {
	return context.WithValue(ctx, oidcUserContext{}, userInfo)
}

// UserInfoFromContext returns the OIDC user info from the provided context.
// It returns nil if no user info is found.
func UserInfoFromContext(ctx context.Context) *goth.User {
	val := ctx.Value(oidcUserContext{})
	if userInfo, ok := val.(*goth.User); ok {
		return userInfo
	}
	return nil
}
