# dioad/auth

Authentication and authorization for Go services: OIDC clients and token
validation, HTTP middleware for machine and browser callers, local
credentials, and a principal-and-role model to authorize against.

```bash
go get github.com/dioad/auth
```

Every package documents itself on
[pkg.go.dev](https://pkg.go.dev/github.com/dioad/auth), and the examples
named below are runnable `Example` tests: their code is checked by
`go test`, so it matches the current API.

## Choose a package

| You want to… | Use | Start with |
|---|---|---|
| Protect an API with bearer tokens from one or more identity providers | `http/server` | `ExampleOAuth2ValidatorHandler`, `APIMiddlewares` |
| Turn validated claims into a principal with roles | `claimrolemapping`, `http/middleware` | `ExampleBuildPrincipalExtractor`, `ExamplePrincipalExtractionHandler` |
| Authorize a principal | `authz` | `ExampleCheck_roleAuthorizer`, `ExampleResolveScope` |
| Limit each caller's request rate | `http/server` | `ExampleNewRateLimiter` |
| Sign a browser in with OIDC and keep tokens server-side (BFF) | `http/browsersession` | `ExampleNewApp`, `ExampleCookieSet` |
| Sign a browser in with a local username and password | `http/formauth`, `http/basic/htpasswd` | `ExampleHandler_Middleware`, `ExampleStore` |
| Accept HTTP Basic credentials | `http/basic` | `ExampleHandler_Wrap` |
| Sign or verify requests with a shared HMAC key | `http/hmac` | `Example`, `ExampleClientAuth_AddAuth` |
| Call another service with a token from your identity provider | `oidc` | `ExampleNewIdentityClient` |
| Sign a user in to a CLI with the device flow | `oidc` | `ExampleNewDeviceCodeUI` |
| Authenticate a workload on GitHub Actions, AWS or Fly.io | `oidc/githubactions`, `oidc/aws`, `oidc/flyio` | `ExamplePrincipalSource` in each |
| Send Basic credentials, from config or netrc, on outgoing requests | `http/basic` | `ExampleClientAuth_Transport` |

## Packages

**Identity and authorization**

- `.` (`auth`): the `PrincipalContext` a request is authorized as, and the
  `PrincipalExtractor` port that builds it from validated credentials.
- `authctx`: context accessors for what authentication middleware found.
- `authz`: authorization decisions over a principal, its roles and scopes.
- `claimrolemapping`, `mapper`: configuration-driven mapping from token
  claims to roles.

**Tokens**

- `jwt`: JWT validation and composable claim predicates.
- `oidc`: OIDC client, discovery, token sources, validators, readiness
  probes and the device flow.
- `oidc/githubactions`, `oidc/aws`, `oidc/flyio`: workload identity token
  sources and principal sources for each platform.

**HTTP**

- `http/server`: the authentication chain for an API, readiness checks and a
  per-principal rate limiter, as `dioad/net/http` server options.
- `http/middleware`, `http/middleware/jwt`: principal extraction and bearer
  JWT middleware.
- `http/middleware/oidc`: browser OIDC login with cookie sessions;
  `BrowserConfig` is its validated configuration.
- `http/browsersession`: the backend-for-frontend arrangement of that login,
  with encrypted session cookies.
- `http/formauth`: login form and server-side sessions for local accounts.
- `http/basic`, `http/basic/htpasswd`: HTTP Basic authentication, and safe
  management of its bcrypt credentials file.
- `http/hmac`, `http/github`: HMAC request signing and GitHub token
  authentication.
- `http`: selects one of the above from a `ServerConfig`.
- `http/oidc`: legacy goth-based login; prefer `http/browsersession` or
  `http/middleware/oidc`.

**Testing**

- `testutil`: a mock OIDC identity provider served over HTTP.
- `oidc` takes `WithHTTPClient`, `WithClock`, `WithKeyFunc` and
  `WithJWKSProvider` options so tests need neither a network nor a real
  clock.

## Programs

- [`examples/`](examples): complete, runnable services: an
  [API with role checks](examples/api-auth), a
  [browser session](examples/browser-session),
  [service-to-service calls](examples/service-to-service),
  [OIDC token validation](examples/oidc-auth) and
  [GitHub Actions OIDC](examples/githubactions-oidc). CI starts each one
  and checks its behaviour with `scripts/run-examples.sh`.
- [`cmd/auth-debug`](cmd/auth-debug/README.md): detects the platform it runs
  on, fetches an OIDC token and prints its claims.

## Development

Before committing, run:

```bash
go build ./...
go fix ./...
go fmt ./...
go vet ./...
go test -race ./...
```

CI also requires each library package to keep at least 70% statement
coverage. Run `scripts/coverage-floor.sh <packages>` to check this locally.
