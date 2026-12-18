package pocketid

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/pdeslaur/caddy-pocketid/internal/issuer"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Bearer{})
	httpcaddyfile.RegisterHandlerDirective("pocketid_bearer", parseBearerCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("pocketid_bearer", httpcaddyfile.Before, "basicauth")
}

// protectedResourcePath is where RFC 9728 places a protected resource's
// metadata, before the resource identifier's path.
const protectedResourcePath = "/.well-known/oauth-protected-resource"

// scopes are the scopes clients are told to ask for: offline_access, for a
// refresh token, without which they sign in again when the access token
// expires.
var scopes = []string{"offline_access"}

// Bearer gates requests behind PocketID access tokens, for clients that
// aren't browsers, such as MCP clients. It serves the resource's metadata
// (RFC 9728), naming the issuer as its authorization server, and passes on
// requests whose Authorization header holds a JWT access token (RFC 9068)
// the issuer signed for Resource.
type Bearer struct {
	Issuer string `json:"issuer"`
	// Resource is the resource identifier: the audience the access tokens
	// must name, and the resource the metadata describes.
	Resource string `json:"resource"`
	// ClientIDs, when set, are the clients whose access tokens are accepted,
	// by their client_id claim.
	ClientIDs    []string      `json:"client_ids,omitempty"`
	ClaimHeaders []ClaimHeader `json:"claim_headers,omitempty"`

	provider     *issuer.Provider
	metadataPath string
	metadataURL  string
	logger       *zap.Logger
}

func (Bearer) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.pocketid_bearer",
		New: func() caddy.Module { return new(Bearer) },
	}
}

func (b *Bearer) Provision(ctx caddy.Context) error {
	if b.Issuer == "" {
		return fmt.Errorf("issuer is required")
	}
	if b.Resource == "" {
		return fmt.Errorf("resource is required")
	}
	u, err := url.Parse(b.Resource)
	if err != nil {
		return fmt.Errorf("invalid resource: %w", err)
	}
	b.metadataPath = protectedResourcePath + strings.TrimSuffix(u.EscapedPath(), "/")
	b.metadataURL = (&url.URL{Scheme: u.Scheme, Host: u.Host}).String() + b.metadataPath
	b.provider = issuer.New(b.Issuer)
	b.logger = ctx.Logger()
	return nil
}

func (b *Bearer) Validate() error {
	if _, err := url.ParseRequestURI(b.Issuer); err != nil {
		return fmt.Errorf("invalid issuer URL: %w", err)
	}
	// RFC 8707 section 2: an absolute URI without a fragment.
	u, err := url.Parse(b.Resource)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("resource must be an absolute URL without a fragment")
	}
	return nil
}

func (b *Bearer) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if r.URL.Path == b.metadataPath {
		return b.serveMetadata(w, r)
	}

	token, ok := bearerToken(r)
	if !ok {
		b.challenge(w, "")
		return nil
	}
	if _, err := b.provider.Discover(r.Context()); err != nil {
		b.logger.Error("OIDC provider unavailable", zap.Error(err))
		return caddyhttp.Error(http.StatusBadGateway, err)
	}
	claims, err := b.provider.ValidateAccessToken(r.Context(), token, b.Resource)
	if err != nil {
		b.logger.Info("access token refused", zap.Error(err))
		b.challenge(w, "invalid_token")
		return nil
	}
	if len(b.ClientIDs) > 0 {
		clientID, _ := claims["client_id"].(string)
		if !slices.Contains(b.ClientIDs, clientID) {
			b.logger.Info("access token refused", zap.String("client_id", clientID), zap.String("reason", "client not allowed"))
			b.challenge(w, "invalid_token")
			return nil
		}
	}
	return next.ServeHTTP(w, b.forward(r, claims))
}

// serveMetadata answers with the protected resource's metadata, which needs
// no token.
func (b *Bearer) serveMetadata(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		return caddyhttp.Error(http.StatusMethodNotAllowed, nil)
	}
	body, err := json.Marshal(map[string]any{
		"resource":                 b.Resource,
		"authorization_servers":    []string{b.Issuer},
		"bearer_methods_supported": []string{"header"},
		"scopes_supported":         scopes,
	})
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(body)
	return err
}

// challenge answers 401 with the WWW-Authenticate header pointing clients at
// the resource's metadata (RFC 9728 section 5.1), and the RFC 6750 error code
// when a token was sent, with the scopes to ask for (RFC 6750 section 3).
func (b *Bearer) challenge(w http.ResponseWriter, errorCode string) {
	value := fmt.Sprintf("Bearer resource_metadata=%q, scope=%q", b.metadataURL, strings.Join(scopes, " "))
	if errorCode != "" {
		value += fmt.Sprintf(", error=%q", errorCode)
	}
	w.Header().Set("WWW-Authenticate", value)
	w.WriteHeader(http.StatusUnauthorized)
}

// bearerToken returns the token of an Authorization header using the Bearer
// scheme, whose name is case-insensitive.
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// forward clones the request without its Authorization header and sets the
// claim-derived headers. Claim headers are always removed from the incoming
// request first, so a client cannot supply its own value when the claim is
// absent from the token.
func (b *Bearer) forward(r *http.Request, claims map[string]any) *http.Request {
	r = r.Clone(r.Context())
	r.Header.Del("Authorization")
	for _, ch := range b.ClaimHeaders {
		r.Header.Del(ch.Header)
		if v, ok := claims[ch.Claim].(string); ok {
			r.Header.Set(ch.Header, v)
		}
	}
	return r
}

func parseBearerCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	b := &Bearer{}
	if err := b.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Bearer) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next() // consume directive name
	for d.NextBlock(0) {
		switch d.Val() {
		case "issuer":
			if !d.NextArg() {
				return d.ArgErr()
			}
			b.Issuer = d.Val()
		case "resource":
			if !d.NextArg() {
				return d.ArgErr()
			}
			b.Resource = d.Val()
		case "client_id":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return d.ArgErr()
			}
			b.ClientIDs = append(b.ClientIDs, args...)
		case "forward_claim":
			args := d.RemainingArgs()
			if len(args) != 2 {
				return d.Errf("forward_claim requires exactly two arguments: claim header")
			}
			b.ClaimHeaders = append(b.ClaimHeaders, ClaimHeader{Claim: args[0], Header: args[1]})
		default:
			return d.Errf("unknown subdirective: %s", d.Val())
		}
	}
	return nil
}

var (
	_ caddy.Provisioner           = (*Bearer)(nil)
	_ caddy.Validator             = (*Bearer)(nil)
	_ caddyhttp.MiddlewareHandler = (*Bearer)(nil)
	_ caddyfile.Unmarshaler       = (*Bearer)(nil)
)
