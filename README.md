# caddy-pocketid

A [Caddy](https://caddyserver.com) middleware plugin that protects sites with [PocketID](https://github.com/stonith404/pocket-id) OIDC authentication.

## What

`caddy-pocketid` intercepts incoming HTTP requests and enforces authentication via your PocketID instance before passing them to the backend. Unauthenticated requests are redirected through the OpenID Connect authorization code flow with PKCE. Once authenticated, a signed session token is stored in a secure cookie; subsequent requests are validated locally without additional round-trips to PocketID.

## Why

PocketID is a lightweight, self-hosted identity provider built for home labs and small teams. If you already run Caddy as your reverse proxy, this plugin lets you add SSO in front of any upstream service without deploying a separate auth proxy or modifying the application itself. The entire auth flow — discovery, PKCE, token exchange, and JWT validation — is handled by the plugin using the standard `coreos/go-oidc` library, so there is nothing extra to operate. For clients that aren't browsers, such as MCP clients, `pocketid_bearer` accepts PocketID access tokens instead; see [Access tokens for clients that aren't browsers](#access-tokens-for-clients-that-arent-browsers).

## Getting started

### 1. Build Caddy with the plugin

```bash
xcaddy build --with github.com/pdeslaur/caddy-pocketid
```

### 2. Register an OIDC application in PocketID

In your PocketID admin panel, create an application and note the **Client ID** and **Client Secret**. Set the redirect URI to:

```
https://<your-domain>/auth/callback
```

### 3. Configure your Caddyfile

```caddyfile
example.com {
    pocketid_auth {
        issuer        https://id.example.com
        client_id     {$POCKETID_CLIENT_ID}
        client_secret {$POCKETID_CLIENT_SECRET}
    }

    reverse_proxy localhost:8080
}
```

### Exempting paths from authentication

Use Caddy's native matchers to apply `pocketid_auth` only where needed.

**Exempt specific paths** (e.g. a health check and a public API prefix):

```caddyfile
example.com {
    @protected {
        not path /healthz /api/public/*
    }

    handle @protected {
        pocketid_auth {
            issuer        https://id.example.com
            client_id     {$POCKETID_CLIENT_ID}
            client_secret {$POCKETID_CLIENT_SECRET}
        }
        reverse_proxy localhost:8080
    }

    handle {
        reverse_proxy localhost:8080
    }
}
```

**Exempt requests with a specific query parameter** (e.g. an API key):

```caddyfile
example.com {
    @protected {
        not query apikey=s3cr3t
    }

    handle @protected {
        pocketid_auth {
            issuer        https://id.example.com
            client_id     {$POCKETID_CLIENT_ID}
            client_secret {$POCKETID_CLIENT_SECRET}
        }
        reverse_proxy localhost:8080
    }

    handle {
        reverse_proxy localhost:8080
    }
}
```

See the [Caddy matcher documentation](https://caddyserver.com/docs/caddyfile/matchers) for the full list of available matchers.

### Refreshing sessions

With `refresh`, the plugin keeps the refresh token PocketID issues with the id_token in a second cookie, `pocketid_refresh`, for 30 days, PocketID's default refresh token lifetime. Once the id_token has expired, or its cookie is gone after the browser restarts, the plugin redeems the refresh token, authenticating the client as it does for a login, and serves the request without a redirect. This keeps `fetch` requests, form posts and WebSockets working past the id_token's lifetime, which a redirect to PocketID would break. PocketID rotates the refresh token and checks again that the user is allowed the client on each refresh. A refresh token PocketID rejects is cleared, and the request redirects to log in. While PocketID can't be reached, the request fails with 502 and the refresh token is kept, so a PocketID restart doesn't sign anyone out.

Since PocketID 3.0, a refresh token lasts only as long as the PocketID sign-in it was issued in, `SESSION_DURATION` (24 hours by default), because the plugin doesn't request `offline_access` unless [`scope`](#configuration-reference) adds it. After that, the refresh is rejected and the request redirects to log in to PocketID again.

```caddyfile
example.com {
    pocketid_auth {
        issuer        https://id.example.com
        client_id     {$POCKETID_CLIENT_ID}
        client_secret {$POCKETID_CLIENT_SECRET}
        refresh
    }

    reverse_proxy localhost:8080
}
```

Neither session cookie is forwarded to the backend.

### Forwarding the ID token

With `forward_id_token`, the plugin sets a request header to the session's ID token, unchanged, so the service behind it can prove to another service who is signed in. The other service must verify the token itself: its signature against PocketID's keys, its issuer, its audience (`client_id`) and its expiry. With `refresh`, a request that renews the session carries the renewed token. A header of that name sent by the client is replaced.

> [!WARNING]
> Whoever holds the token can act as proof of the user until it expires, an hour after PocketID issues it. Forward it only to a service that needs it.

```caddyfile
example.com {
    pocketid_auth {
        issuer           https://id.example.com
        client_id        {$POCKETID_CLIENT_ID}
        client_secret    {$POCKETID_CLIENT_SECRET}
        scope            groups
        forward_id_token X-Id-Token
    }

    reverse_proxy localhost:8080
}
```

`scope groups` asks PocketID to put the names of the user's groups in the token, as its `groups` claim.

- After adding a scope, users must sign in again to get it: renewing a session keeps the scopes it was signed in with.
- PocketID ignores scopes it doesn't know, so a typo gives no error.
- The plugin never logs the token, but with Caddy's debug logging on, `reverse_proxy` logs the headers it sends to the backend, this one included.
- The token is kept in a cookie, and browsers refuse cookies over about 4 KB. A user in very many groups, over a hundred, can exceed that and be redirected to log in endlessly. The plugin logs a warning with the token's size when it is too large.

### Signing out

With `logout_path`, a request to that path signs the user out: the plugin deletes both session cookies and redirects to PocketID's `end_session_endpoint` ([RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)), with the id_token as `id_token_hint`. PocketID ends its own session and returns the browser to `post_logout_redirect`, `/` by default, on the request's host. Register that URL among the client's logout callback URLs in PocketID: otherwise PocketID asks the user to confirm and doesn't send them back. Without an id_token, PocketID asks too. A request whose `Sec-Fetch-Site` is `cross-site` or `same-site` is refused, so another site can't sign users out; a link or a script on the same site, or the address typed in, works.

```caddyfile
example.com {
    pocketid_auth {
        issuer        https://id.example.com
        client_id     {$POCKETID_CLIENT_ID}
        client_secret {$POCKETID_CLIENT_SECRET}
        logout_path   /auth/logout
    }

    reverse_proxy localhost:8080
}
```

Against an issuer without an `end_session_endpoint`, the plugin deletes the cookies and redirects to `post_logout_redirect` itself.

### Clients without a secret

With `client_assertion spiffe` and no `client_secret`, each code exchange and refresh authenticates the client with a JWT-SVID (RFC 7523), fetched from the [SPIFFE Workload API](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/#spiffe-workload-api) at `SPIFFE_ENDPOINT_SOCKET` with the issuer as its audience. In PocketID, give the client a federated identity whose issuer is your SPIRE server's JWT issuer, whose subject is the workload's SPIFFE ID, and whose audience is the issuer URL here. A login fails with 502 when the Workload API can't be reached.

```caddyfile
example.com {
    pocketid_auth {
        issuer           https://id.example.com
        client_id        {$POCKETID_CLIENT_ID}
        client_assertion spiffe
    }

    reverse_proxy localhost:8080
}
```

With neither `client_secret` nor `client_assertion`, the plugin is a public client, relying on PKCE alone.

Without a secret, the OAuth2 state is signed with a random key made at startup, so restarting Caddy fails only the logins in flight.

## Access tokens for clients that aren't browsers

`pocketid_bearer` protects a site for clients that send an access token instead of following redirects, such as [MCP](https://modelcontextprotocol.io) clients. It needs no client of its own: the clients sign in with PocketID themselves, and the plugin only checks their tokens, locally, against PocketID's signing keys.

- A request to `/.well-known/oauth-protected-resource`, followed by the resource's path if it has one, gets the resource's metadata ([RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)), naming PocketID as its authorization server and `offline_access` as the scope to ask for. MCP clients read it to find where to sign in; with `offline_access`, PocketID gives them a refresh token, so they don't sign in again each time the access token expires.
- Any other request needs `Authorization: Bearer <token>`: a JWT access token ([RFC 9068](https://www.rfc-editor.org/rfc/rfc9068), header `typ: at+jwt`) signed by PocketID, unexpired, whose audience includes `resource`, and, with `client_id`, issued to one of those clients. Without one, or with one failing a check, the request gets `401` with `WWW-Authenticate: Bearer resource_metadata="...", scope="offline_access"`, and `error="invalid_token"` when a token was sent.
- The `Authorization` header isn't forwarded to the backend; `forward_claim` sets headers from the token's claims, as with `pocketid_auth`.
- A request fails with 502 while PocketID can't be discovered.

In PocketID, add an API whose resource URI is `resource`, and give the clients user-delegated access to it. PocketID puts an API's resource URI in a token's audience only when the client asks for it with the `resource` parameter, as MCP clients do, and refuses a resource it doesn't know. A token stays valid until it expires, since the plugin doesn't ask PocketID about it; PocketID checks again that the user is allowed the client on each refresh, so the client's access token lifetime bounds how long a removed user keeps access.

```caddyfile
mcp.example.com {
    pocketid_bearer {
        issuer    https://id.example.com
        resource  https://mcp.example.com
        client_id {$MCP_CLIENT_ID}
    }

    reverse_proxy localhost:8081
}
```

| Option | Required | Default | Description |
|---|---|---|---|
| `issuer` | Yes | — | Base URL of your PocketID instance. |
| `resource` | Yes | — | The resource identifier: the API's resource URI in PocketID, which access tokens must have in their audience. An absolute URL without a fragment. |
| `client_id` | No | any client | Clients whose access tokens are accepted, by their `client_id` claim. Takes several, and can be repeated. |
| `forward_claim claim header` | No | — | Forward a claim of the access token as a request header. Can be repeated. |

## Configuration reference

| Option | Required | Default | Description |
|---|---|---|---|
| `issuer` | Yes | — | Base URL of your PocketID instance (e.g. `https://id.example.com`). |
| `client_id` | Yes | — | OAuth2 client ID registered in PocketID. |
| `client_secret` | No | — | OAuth2 client secret. Use `{$VAR}` to avoid hardcoding. Exclusive with `client_assertion`. |
| `client_assertion` | No | — | `spiffe` authenticates the client with a JWT-SVID instead of a secret; see [Clients without a secret](#clients-without-a-secret). |
| `callback_path` | No | `/auth/callback` | Path Caddy listens on for the OIDC redirect. Must match the redirect URI configured in PocketID. |
| `logout_path` | No | — | Path signing the user out, here and in PocketID; see [Signing out](#signing-out). Must differ from `callback_path`. |
| `post_logout_redirect` | No | `/` | Path the browser returns to once signed out, on the request's host. Needs `logout_path`. |
| `cookie_domain` | No | — | Domain to scope the session cookie to (e.g. `example.com`). Useful when protecting multiple subdomains with a single login. |
| `prompt` | No | — | OIDC [`prompt` parameter](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest) sent on every authorization request. Common values: `login` (force re-authentication), `consent` (force consent screen), `select_account`, `none`. |
| `refresh` | No | off | Renew expired sessions with PocketID's refresh token instead of redirecting; see [Refreshing sessions](#refreshing-sessions). |
| `set_header key value` | No | — | Inject a static header into every authenticated request before it reaches the backend. Can be repeated. Use `{$VAR}` for secrets (e.g. a shared Basic Auth credential). |
| `forward_claim claim header` | No | — | Forward a JWT claim from the session token as a request header. Can be repeated. Common claims: `sub`, `email`, `name`, `preferred_username`. |
| `scope` | No | — | Scopes to request besides `openid email profile`, e.g. `groups`. Takes several, and can be repeated. Users must sign in again to get a new scope. |
| `forward_id_token header` | No | — | Set a request header to the session's ID token. Forward it only to a service that needs it; see [Forwarding the ID token](#forwarding-the-id-token). |
