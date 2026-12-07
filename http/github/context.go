package github

import (
	"context"
	"fmt"

	"golang.org/x/oauth2"

	"github.com/google/go-github/v93/github"

	"github.com/dioad/auth/authctx"
	"github.com/dioad/generics"
)

// FetchUserInfo retrieves GitHub user information using the provided access token.
// It fetches basic profile info and the primary email address.
func FetchUserInfo(accessToken string) (*authctx.GitHubUserInfo, error) {
	client, err := userClient(accessToken, "")
	if err != nil {
		return nil, err
	}
	return fetchUserInfo(context.Background(), client)
}

// userClient returns a GitHub API client that acts as the owner of
// accessToken, against baseURL or, when empty, the public GitHub API.
func userClient(accessToken, baseURL string) (*github.Client, error) {
	opts := []github.ClientOptionsFunc{
		github.WithHTTPClient(oauth2.NewClient(context.Background(), &TokenSource{AccessToken: accessToken})),
	}
	if baseURL != "" {
		opts = append(opts, github.WithURLs(&baseURL, nil))
	}
	client, err := github.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create github client: %w", err)
	}
	return client, nil
}

func fetchUserInfo(ctx context.Context, client *github.Client) (*authctx.GitHubUserInfo, error) {
	u, _, err := client.Users.Get(ctx, "")
	if err != nil {
		return nil, err
	}

	emails, _, err := client.Users.ListEmails(ctx, &github.ListOptions{PerPage: 10})
	if err != nil {
		return nil, err
	}

	userInfo := &authctx.GitHubUserInfo{
		Login:    u.GetLogin(),
		Name:     u.GetName(),
		WebSite:  u.GetBlog(),
		Company:  u.GetCompany(),
		Location: u.GetLocation(),
		PlanName: u.GetPlan().GetName(),
	}

	primaryEmail, err := generics.SelectOne(emails, func(e *github.UserEmail) bool {
		return e.GetPrimary()
	})
	if err != nil {
		return nil, err
	}

	userInfo.PrimaryEmail = primaryEmail.GetEmail()
	userInfo.PrimaryEmailVerified = primaryEmail.GetVerified()

	return userInfo, nil
}
