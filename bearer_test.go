package pocketid

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const testResource = "https://mcp.example.com"

// accessTokenIssuer is a fake issuer publishing discovery and its signing key,
// which mints access tokens.
type accessTokenIssuer struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newAccessTokenIssuer(t *testing.T) *accessTokenIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	iss := &accessTokenIssuer{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"id_token_signing_alg_values_supported":["RS256"]}`,
			iss.URL, iss.URL+"/authorize", iss.URL+"/token", iss.URL+"/keys")
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: key.Public(), KeyID: "test", Algorithm: string(jose.RS256), Use: "sig"},
		}})
	})
	iss.Server = httptest.NewServer(mux)
	t.Cleanup(iss.Close)
	return iss
}

// accessToken is what mint signs: typ goes in the header, the rest in the
// claims.
type accessToken struct {
	typ      string
	issuer   string
	audience []string
	clientID string
	subject  string
	expiry   time.Time
	key      *rsa.PrivateKey
}

// validToken returns the claims of a token the middleware accepts.
func (iss *accessTokenIssuer) validToken() accessToken {
	return accessToken{
		typ:      "at+jwt",
		issuer:   iss.URL,
		audience: []string{testResource, iss.URL},
		clientID: "mcp-client",
		subject:  "user-1",
		expiry:   time.Now().Add(time.Hour),
		key:      iss.key,
	}
}

func (at accessToken) mint(t *testing.T) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(at.typ)).WithHeader("kid", "test")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: at.key}, opts)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	token, err := jwt.Signed(signer).Claims(struct {
		jwt.Claims
		ClientID string `json:"client_id"`
	}{
		Claims: jwt.Claims{
			Issuer:   at.issuer,
			Subject:  at.subject,
			Audience: at.audience,
			IssuedAt: jwt.NewNumericDate(time.Now()),
			Expiry:   jwt.NewNumericDate(at.expiry),
		},
		ClientID: at.clientID,
	}).Serialize()
	if err != nil {
		t.Fatalf("signing token: %v", err)
	}
	return token
}

func newTestBearer(t *testing.T, b *Bearer) *Bearer {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: t.Context()})
	t.Cleanup(cancel)
	if err := b.Provision(ctx); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if err := b.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return b
}

// backendRequest records the request the backend received, if any.
type backendRequest struct {
	reached bool
	header  http.Header
}

// serve sends r through b, returning the response and what reached the
// backend.
func serve(t *testing.T, b *Bearer, r *http.Request) (*httptest.ResponseRecorder, *backendRequest) {
	t.Helper()
	got := &backendRequest{}
	next := handlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		got.reached = true
		got.header = r.Header.Clone()
		return nil
	})
	w := httptest.NewRecorder()
	if err := b.ServeHTTP(w, r, next); err != nil {
		t.Fatalf("ServeHTTP: %v", err)
	}
	return w, got
}

type handlerFunc func(http.ResponseWriter, *http.Request) error

func (f handlerFunc) ServeHTTP(w http.ResponseWriter, r *http.Request) error { return f(w, r) }

// TestBearerMetadata checks that the protected resource's metadata is served
// without a token, at the RFC 9728 path of the resource identifier.
func TestBearerMetadata(t *testing.T) {
	tests := []struct {
		resource string
		path     string
	}{
		{"https://mcp.example.com", "/.well-known/oauth-protected-resource"},
		{"https://mcp.example.com/", "/.well-known/oauth-protected-resource"},
		{"https://example.com/mcp", "/.well-known/oauth-protected-resource/mcp"},
	}
	for _, tt := range tests {
		t.Run(tt.resource, func(t *testing.T) {
			b := newTestBearer(t, &Bearer{Issuer: "https://id.example.com", Resource: tt.resource})
			w, backend := serve(t, b, httptest.NewRequest(http.MethodGet, tt.path, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", w.Code)
			}
			if backend.reached {
				t.Error("metadata request reached the backend")
			}
			if ct := w.Header().Get("Content-Type"); ct != "application/json" {
				t.Errorf("Content-Type = %q", ct)
			}
			var got map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("parsing metadata: %v", err)
			}
			want := map[string]any{
				"resource":                 tt.resource,
				"authorization_servers":    []any{"https://id.example.com"},
				"bearer_methods_supported": []any{"header"},
				"scopes_supported":         []any{"offline_access"},
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("metadata = %v, want %v", got, want)
			}
		})
	}
}

// TestBearerChallenge checks that a request without a usable Authorization
// header gets a 401 pointing at the metadata, without an error code.
func TestBearerChallenge(t *testing.T) {
	b := newTestBearer(t, &Bearer{Issuer: "https://id.example.com", Resource: "https://example.com/mcp"})
	for _, authorization := range []string{"", "Basic dXNlcjpwYXNz", "Bearer", "Bearer   "} {
		t.Run(authorization, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			if authorization != "" {
				r.Header.Set("Authorization", authorization)
			}
			w, backend := serve(t, b, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
			if backend.reached {
				t.Error("request reached the backend")
			}
			want := `Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource/mcp", scope="offline_access"`
			if got := w.Header().Get("WWW-Authenticate"); got != want {
				t.Errorf("WWW-Authenticate = %q, want %q", got, want)
			}
		})
	}
}

// TestBearerAccepts checks that a valid access token reaches the backend
// without its Authorization header, with its claims forwarded and a client's
// own claim headers removed.
func TestBearerAccepts(t *testing.T) {
	iss := newAccessTokenIssuer(t)
	b := newTestBearer(t, &Bearer{
		Issuer:       iss.URL,
		Resource:     testResource,
		ClientIDs:    []string{"other-client", "mcp-client"},
		ClaimHeaders: []ClaimHeader{{Claim: "sub", Header: "X-User"}, {Claim: "email", Header: "X-Email"}},
	})

	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r.Header.Set("Authorization", "bearer "+iss.validToken().mint(t))
	r.Header.Set("X-User", "spoofed")
	r.Header.Set("X-Email", "spoofed@example.com")
	w, backend := serve(t, b, r)

	if !backend.reached {
		t.Fatalf("backend not reached: status %d, WWW-Authenticate %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	if got := backend.header.Get("Authorization"); got != "" {
		t.Errorf("Authorization forwarded: %q", got)
	}
	if got := backend.header.Get("X-User"); got != "user-1" {
		t.Errorf("X-User = %q, want user-1", got)
	}
	if got, ok := backend.header["X-Email"]; ok {
		t.Errorf("X-Email = %q, want it removed: the token has no email claim", got)
	}
}

// TestBearerAnyClient checks that without client_id, a token from any client
// is accepted.
func TestBearerAnyClient(t *testing.T) {
	iss := newAccessTokenIssuer(t)
	b := newTestBearer(t, &Bearer{Issuer: iss.URL, Resource: testResource})
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+iss.validToken().mint(t))
	if _, backend := serve(t, b, r); !backend.reached {
		t.Error("backend not reached")
	}
}

// TestBearerRefuses checks that tokens failing any check get a 401 with
// invalid_token, without reaching the backend.
func TestBearerRefuses(t *testing.T) {
	iss := newAccessTokenIssuer(t)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	b := newTestBearer(t, &Bearer{Issuer: iss.URL, Resource: testResource, ClientIDs: []string{"mcp-client"}})

	tests := []struct {
		name  string
		token func() string
	}{
		{"id_token type", func() string { at := iss.validToken(); at.typ = "JWT"; return at.mint(t) }},
		{"other audience", func() string {
			at := iss.validToken()
			at.audience = []string{"https://other.example.com", iss.URL}
			return at.mint(t)
		}},
		{"expired", func() string { at := iss.validToken(); at.expiry = time.Now().Add(-time.Minute); return at.mint(t) }},
		{"other issuer", func() string { at := iss.validToken(); at.issuer = "https://evil.example.com"; return at.mint(t) }},
		{"other key", func() string { at := iss.validToken(); at.key = otherKey; return at.mint(t) }},
		{"other client", func() string { at := iss.validToken(); at.clientID = "other-client"; return at.mint(t) }},
		{"no client", func() string { at := iss.validToken(); at.clientID = ""; return at.mint(t) }},
		{"not a JWT", func() string { return "opaque-token" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			r.Header.Set("Authorization", "Bearer "+tt.token())
			w, backend := serve(t, b, r)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", w.Code)
			}
			if backend.reached {
				t.Error("request reached the backend")
			}
			want := `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", scope="offline_access", error="invalid_token"`
			if got := w.Header().Get("WWW-Authenticate"); got != want {
				t.Errorf("WWW-Authenticate = %q, want %q", got, want)
			}
		})
	}
}

// TestBearerIssuerUnavailable checks that a token can't be checked, and the
// request fails with 502, while the issuer can't be discovered.
func TestBearerIssuerUnavailable(t *testing.T) {
	iss := newAccessTokenIssuer(t)
	token := iss.validToken().mint(t)
	iss.Close()
	b := newTestBearer(t, &Bearer{Issuer: iss.URL, Resource: testResource})

	r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	err := b.ServeHTTP(httptest.NewRecorder(), r, handlerFunc(func(http.ResponseWriter, *http.Request) error {
		t.Error("request reached the backend")
		return nil
	}))
	var herr caddyhttp.HandlerError
	if !errors.As(err, &herr) || herr.StatusCode != http.StatusBadGateway {
		t.Errorf("ServeHTTP with issuer down: got %v, want 502 HandlerError", err)
	}
}

func TestBearerValidate(t *testing.T) {
	for _, resource := range []string{"", "mcp.example.com", "/mcp", "https://mcp.example.com/#frag"} {
		t.Run(resource, func(t *testing.T) {
			b := &Bearer{Issuer: "https://id.example.com", Resource: resource}
			if err := b.Validate(); err == nil {
				t.Errorf("Validate accepted resource %q", resource)
			}
		})
	}
}

func TestBearerUnmarshalCaddyfile(t *testing.T) {
	d := caddyfile.NewTestDispenser(`pocketid_bearer {
		issuer        https://id.example.com
		resource      https://mcp.example.com
		client_id     a b
		client_id     c
		forward_claim sub X-User
	}`)
	var b Bearer
	if err := b.UnmarshalCaddyfile(d); err != nil {
		t.Fatalf("UnmarshalCaddyfile: %v", err)
	}
	want := Bearer{
		Issuer:       "https://id.example.com",
		Resource:     "https://mcp.example.com",
		ClientIDs:    []string{"a", "b", "c"},
		ClaimHeaders: []ClaimHeader{{Claim: "sub", Header: "X-User"}},
	}
	if !reflect.DeepEqual(b, want) {
		t.Errorf("got %+v, want %+v", b, want)
	}

	for _, input := range []string{
		"pocketid_bearer {\n client_id\n}",
		"pocketid_bearer {\n forward_claim sub\n}",
		"pocketid_bearer {\n unknown x\n}",
	} {
		if err := new(Bearer).UnmarshalCaddyfile(caddyfile.NewTestDispenser(input)); err == nil {
			t.Errorf("UnmarshalCaddyfile(%q) succeeded", strings.ReplaceAll(input, "\n", " "))
		}
	}
}
