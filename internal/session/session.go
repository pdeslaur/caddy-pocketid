// Package session gates requests behind an OIDC login: it validates the
// session cookies, renews them with a refresh token, redirects to log in, and
// completes the login at the callback.
package session

import (
	"cmp"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pdeslaur/caddy-pocketid/internal/issuer"
	"github.com/pdeslaur/caddy-pocketid/internal/state"
	"go.uber.org/zap"
)

const (
	// TokenCookie holds the id_token.
	TokenCookie = "pocketid_token"
	// RefreshCookie holds the refresh token.
	RefreshCookie = "pocketid_refresh"
	// RefreshCookieMaxAge matches PocketID's default refresh token lifetime.
	RefreshCookieMaxAge = 30 * 24 * time.Hour
	// pkceCookiePrefix is followed by the state nonce, giving each login flow
	// its own verifier cookie.
	pkceCookiePrefix = "pocketid_pkce_"
	// maxCookieSize is the longest name and value together that browsers keep.
	maxCookieSize = 4096
)

// ErrIssuerUnavailable is returned, wrapped, when the issuer can't be
// discovered.
var ErrIssuerUnavailable = errors.New("OIDC issuer unavailable")

// Config configures a Manager.
type Config struct {
	Issuer       string
	Credentials  issuer.Credentials
	CallbackPath string
	// LogoutPath, when set, clears the session and ends the issuer's own, then
	// returns the browser to PostLogoutRedirect.
	LogoutPath         string
	PostLogoutRedirect string
	// CookieDomain scopes the session cookies to a domain and its subdomains;
	// empty scopes them to the request's host.
	CookieDomain string
	// Prompt is sent as the prompt parameter of every authorization request.
	Prompt string
	// Refresh stores the refresh token and renews the session with it once
	// the id_token has expired or its cookie is gone, without a redirect.
	Refresh bool
	// Scopes are requested at login besides openid, email and profile.
	Scopes []string
	Logger *zap.Logger
}

// Manager gates requests behind an OIDC login. Valid sessions are identified
// by an id_token stored in a cookie.
type Manager struct {
	cfg    Config
	issuer *issuer.Provider
	// stateKey signs the OAuth2 state: the client secret, or a random key
	// without one, so a restart fails only the logins in flight.
	stateKey string
	logger   *zap.Logger
}

// New returns a Manager for cfg. The issuer is discovered on first use.
func New(cfg Config) (*Manager, error) {
	m := &Manager{
		cfg:      cfg,
		issuer:   issuer.New(cfg.Issuer),
		stateKey: cfg.Credentials.Secret,
		logger:   cfg.Logger,
	}
	if m.stateKey == "" {
		key, err := state.NewNonce()
		if err != nil {
			return nil, fmt.Errorf("generating state key: %w", err)
		}
		m.stateKey = key
	}
	if m.logger == nil {
		m.logger = zap.NewNop()
	}
	return m, nil
}

// Next serves an authenticated request with its id_token and the claims in
// it. After a renewal, idToken is the renewed one, which the request's own
// cookie doesn't hold.
type Next func(w http.ResponseWriter, r *http.Request, claims map[string]any, idToken string) error

// Handle completes the login at the callback path, and otherwise calls next
// when the request has a session or redirects to log in when it hasn't. It
// returns next's error as is.
func (m *Manager) Handle(w http.ResponseWriter, r *http.Request, next Next) error {
	if _, err := m.issuer.Discover(r.Context()); err != nil {
		return fmt.Errorf("%w: %w", ErrIssuerUnavailable, err)
	}

	if r.URL.Path == m.cfg.CallbackPath {
		m.callback(w, r)
		return nil
	}

	if m.cfg.LogoutPath != "" && r.URL.Path == m.cfg.LogoutPath {
		return m.logout(w, r)
	}

	claims, idToken, ok, err := m.authenticate(w, r)
	if err != nil {
		return err
	}
	if ok {
		return next(w, r, claims, idToken)
	}

	return m.redirectToLogin(w, r)
}

// authenticate returns the claims of the request's id_token and the id_token
// itself or, with Refresh, those of the one its refresh token renews. It
// returns an error only when the issuer couldn't be asked to renew the
// session.
func (m *Manager) authenticate(w http.ResponseWriter, r *http.Request) (map[string]any, string, bool, error) {
	if cookie, err := r.Cookie(TokenCookie); err == nil {
		claims, err := m.issuer.ValidateToken(r.Context(), cookie.Value, m.cfg.Credentials.ClientID)
		if err == nil {
			return claims, cookie.Value, true, nil
		}
		m.logger.Debug("rejecting token cookie", zap.Error(err))
	}

	if m.cfg.Refresh {
		return m.refresh(w, r)
	}
	return nil, "", false, nil
}

// refresh renews the session from the refresh token cookie, setting both
// cookies again, since PocketID rotates the refresh token. A refresh token
// the issuer rejects is cleared, so the next request doesn't try it again.
// When the issuer can't be asked, the refresh token is kept for the next
// request and ErrIssuerUnavailable is returned: a redirect to log in would
// fail just the same, and clearing the token would sign the user out.
func (m *Manager) refresh(w http.ResponseWriter, r *http.Request) (map[string]any, string, bool, error) {
	cookie, err := r.Cookie(RefreshCookie)
	if err != nil {
		return nil, "", false, nil
	}
	t, err := m.issuer.Refresh(r.Context(), cookie.Value, m.cfg.Credentials)
	if errors.Is(err, issuer.ErrGrantRejected) {
		m.logger.Info("refresh token rejected", zap.Error(err))
		m.clearCookie(w, RefreshCookie)
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, fmt.Errorf("%w: refresh: %w", ErrIssuerUnavailable, err)
	}
	claims, err := m.issuer.ValidateToken(r.Context(), t.IDToken, m.cfg.Credentials.ClientID)
	if err != nil {
		m.logger.Error("refreshed id_token validation failed", zap.Error(err))
		m.clearCookie(w, RefreshCookie)
		return nil, "", false, nil
	}
	if t.RefreshToken == "" {
		t.RefreshToken = cookie.Value
	}
	m.setCookies(w, r, t)
	return claims, t.IDToken, true, nil
}

func (m *Manager) callback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	stateParam := r.URL.Query().Get("state")

	if errParam := r.URL.Query().Get("error"); errParam != "" {
		m.logger.Warn("auth error from provider", zap.String("error", errParam),
			zap.String("description", r.URL.Query().Get("error_description")))
		http.Error(w, "authentication failed", http.StatusUnauthorized)
		return
	}

	payload, err := state.Verify(stateParam, m.stateKey)
	if err != nil {
		m.logger.Warn("invalid state in callback", zap.Error(err))
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}

	verifierCookie, err := r.Cookie(pkceCookiePrefix + payload.Nonce)
	if err != nil {
		http.Error(w, "missing pkce cookie", http.StatusBadRequest)
		return
	}

	t, err := m.issuer.ExchangeCode(r.Context(), code, verifierCookie.Value, m.absoluteURL(r, m.cfg.CallbackPath), m.cfg.Credentials)
	if errors.Is(err, issuer.ErrClientAssertion) {
		m.logger.Error("token exchange failed", zap.Error(err))
		http.Error(w, "client assertion unavailable", http.StatusBadGateway)
		return
	}
	if err != nil {
		m.logger.Error("token exchange failed", zap.Error(err))
		http.Error(w, "token exchange failed", http.StatusInternalServerError)
		return
	}

	if _, err := m.issuer.ValidateToken(r.Context(), t.IDToken, m.cfg.Credentials.ClientID); err != nil {
		m.logger.Error("id_token validation failed", zap.Error(err))
		http.Error(w, "invalid id_token", http.StatusBadGateway)
		return
	}

	m.setCookies(w, r, t)

	http.SetCookie(w, &http.Cookie{
		Name:   verifierCookie.Name,
		Value:  "",
		Path:   m.cfg.CallbackPath,
		MaxAge: -1,
	})

	http.Redirect(w, r, localPath(payload.ReturnURL), http.StatusFound)
}

// localPath returns u if it is a path on this host, and "/" otherwise. A
// request path such as "//example.com" or "/\example.com" would otherwise
// redirect off-site after login: browsers read both as a host.
func localPath(u string) string {
	if !strings.HasPrefix(u, "/") || strings.HasPrefix(u, "//") || strings.HasPrefix(u, "/\\") {
		return "/"
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return "/"
	}
	return u
}

func (m *Manager) redirectToLogin(w http.ResponseWriter, r *http.Request) error {
	verifier, challenge, err := issuer.GeneratePKCE()
	if err != nil {
		return fmt.Errorf("generating PKCE: %w", err)
	}
	nonce, err := state.NewNonce()
	if err != nil {
		return fmt.Errorf("generating nonce: %w", err)
	}

	st := state.Encode(nonce, r.URL.RequestURI(), m.stateKey)
	authURL, err := m.issuer.AuthURL(r.Context(), m.cfg.Credentials.ClientID, m.absoluteURL(r, m.cfg.CallbackPath), st, challenge, m.cfg.Prompt, m.cfg.Scopes)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIssuerUnavailable, err)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     pkceCookiePrefix + nonce,
		Value:    verifier,
		Path:     m.cfg.CallbackPath,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   300,
	})

	http.Redirect(w, r, authURL, http.StatusFound)
	return nil
}

// setCookies stores the id_token and, with Refresh, the refresh token.
func (m *Manager) setCookies(w http.ResponseWriter, r *http.Request, t issuer.Tokens) {
	if len(TokenCookie)+len(t.IDToken) > maxCookieSize {
		m.logger.Warn("id_token too large for a cookie: browsers may refuse it, and the user can't stay signed in",
			zap.Int("id_token_bytes", len(t.IDToken)), zap.Int("max_cookie_bytes", maxCookieSize))
	}
	http.SetCookie(w, &http.Cookie{
		Name:     TokenCookie,
		Value:    t.IDToken,
		Domain:   m.cookieDomain(),
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
	if !m.cfg.Refresh || t.RefreshToken == "" {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     RefreshCookie,
		Value:    t.RefreshToken,
		Domain:   m.cookieDomain(),
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(RefreshCookieMaxAge.Seconds()),
	})
}

// clearCookie deletes the session cookie name.
func (m *Manager) clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:   name,
		Value:  "",
		Domain: m.cookieDomain(),
		Path:   "/",
		MaxAge: -1,
	})
}

func (m *Manager) cookieDomain() string {
	if m.cfg.CookieDomain == "" {
		return ""
	}
	return "." + m.cfg.CookieDomain
}

// absoluteURL returns the URL of path on the request's host.
func (m *Manager) absoluteURL(r *http.Request, path string) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host + path
}

// StripCookies removes the session cookies from the Cookie headers, so the
// backend never sees the tokens, leaving the others as they were sent.
func StripCookies(h http.Header) {
	var kept []string
	for _, line := range h.Values("Cookie") {
		var parts []string
		for part := range strings.SplitSeq(line, ";") {
			name, _, _ := strings.Cut(strings.TrimSpace(part), "=")
			if name == TokenCookie || name == RefreshCookie {
				continue
			}
			parts = append(parts, strings.TrimSpace(part))
		}
		if len(parts) > 0 {
			kept = append(kept, strings.Join(parts, "; "))
		}
	}
	h.Del("Cookie")
	for _, line := range kept {
		h.Add("Cookie", line)
	}
}

// logout clears the session cookies and sends the browser to the issuer's
// end_session_endpoint, with the id_token as its hint, to end the issuer's
// own session, which then returns it to PostLogoutRedirect; or straight
// there, when the issuer has no end_session_endpoint. A cross-site request is
// refused, so that another site can't sign users out.
func (m *Manager) logout(w http.ResponseWriter, r *http.Request) error {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		http.Error(w, "cross-site logout refused", http.StatusForbidden)
		return nil
	}
	var idToken string
	if cookie, err := r.Cookie(TokenCookie); err == nil {
		idToken = cookie.Value
	}
	returnURL := m.absoluteURL(r, m.cfg.PostLogoutRedirect)
	endSession, err := m.issuer.EndSessionURL(r.Context(), m.cfg.Credentials.ClientID, idToken, returnURL)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIssuerUnavailable, err)
	}
	m.clearCookie(w, TokenCookie)
	m.clearCookie(w, RefreshCookie)
	http.Redirect(w, r, cmp.Or(endSession, returnURL), http.StatusFound)
	return nil
}
