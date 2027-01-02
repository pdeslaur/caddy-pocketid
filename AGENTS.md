# Working on caddy-pocketid

Rules for coding agents and people. The [README](README.md) covers using the plugin.

## Where things are

- `pocketid.go`: the `pocketid_auth` directive, which signs browsers in.
- `bearer.go`: the `pocketid_bearer` directive, which checks access tokens.
- `internal/issuer/`: talks to the OIDC issuer: discovery, token validation, PKCE and SPIFFE client assertions.
- `internal/session/`: gates requests behind a login: session cookies, refresh, the callback and logout.
- `internal/state/`: signs and verifies the OAuth2 state parameter.

Tests sit next to the code they cover.

## Checks

You need Go, git, and a C compiler for the race detector. CI uses the Go version in [`.chainguard/ci/env/default.yaml`](.chainguard/ci/env/default.yaml), which can be newer than the minimum in `go.mod`.

CI runs these on every pull request. Run them before you push:

```bash
go test -race ./...
go vet ./...
gofmt -l .                                                              # must print nothing
go mod tidy -diff
go run golang.org/x/tools/gopls@v0.24.0 check $(git ls-files '*.go')    # must print nothing
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...
go run golang.org/x/tools/go/analysis/passes/modernize/cmd/modernize@v0.52.0 ./...
```

`gofmt -l` and `gopls check` exit zero even when they find a problem, so read their output.

[`.chainguard/ci/go.yaml`](.chainguard/ci/go.yaml) is the source for the checks and the tool versions. When you change it, update this list too.

## Conventions

- **Tests use Go's `testing` package**, with no assertion library. They are hermetic: PocketID is a local test server, so you don't need a real one.
- **Commits and pull request titles** follow [Conventional Commits](https://www.conventionalcommits.org). Pull requests are squash-merged, and release-please writes `CHANGELOG.md` and the releases from the commits, so don't edit the changelog.
