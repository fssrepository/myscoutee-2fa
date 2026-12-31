package mfa

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml/samlsp"
)

func TestComponentIdentityProviderConfiguration(t *testing.T) {
	base := newComponentServer(t)
	for _, tc := range []struct {
		name, issuer, client, back, metadata string
		valid                                bool
	}{
		{"only client", "", "client", "", "", false}, {"only backchannel", "", "", "http://localhost", "", false},
		{"no client", "https://idp.example", "", "", "", false},
		{"broken issuer", "%", "lab", "", "", false}, {"hostless", "file:///tmp", "lab", "", "", false},
		{"bad scheme", "ftp://idp.example", "lab", "", "", false},
		{"insecure", "http://idp.example", "lab", "", "", false},
		{"loopback", "http://127.0.0.1:8080", "lab", "", "", true},
		{"loopback with proxy", "http://localhost:8080", "lab", "https://internal.example", "", true},
		{"broken proxy", "https://idp.example", "lab", "%", "", false},
		{"hostless proxy", "https://idp.example", "lab", "/proxy", "", false},
		{"wrong proxy scheme", "https://idp.example", "lab", "ftp://proxy.example", "", false},
		{"proxy query", "https://idp.example", "lab", "https://proxy.example?a=b", "", false},
		{"invalid metadata", "", "", "", "%", false}, {"ftp metadata", "", "", "", "ftp://idp.example", false},
		{"https metadata", "", "", "", "https://idp.example", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base.config
			c.OIDCIssuer, c.OIDCClientID, c.OIDCBackchannelOrigin, c.SAMLIDPMetadataURL = tc.issuer, tc.client, tc.back, tc.metadata
			if tc.issuer != "" {
				c.OIDCRedirectURL = c.RPOrigin + "/lab/oidc/callback"
			}
			if _, err := NewServer(base.Store, c); (err == nil) != tc.valid {
				t.Fatalf("expected valid=%v, got %v", tc.valid, err)
			}
		})
	}
	c := base.config
	c.RPID = "not a domain!"
	if _, err := NewServer(base.Store, c); err == nil {
		t.Fatal("invalid RP accepted")
	}
	c = base.config
	c.OIDCRedirectURL = c.RPOrigin + "/lab/oidc/callback"
	if _, err := NewServer(base.Store, c); err == nil {
		t.Fatal("redirect without issuer")
	}
	c.OIDCIssuer, c.OIDCClientID = "https://issuer.example", "test"
	c.OIDCRedirectURL = "https://other.example/lab/oidc/callback"
	if _, err := NewServer(base.Store, c); err == nil {
		t.Fatal("wrong callback accepted")
	}
}

func TestComponentDemoOnlyUsesValidLocalSession(t *testing.T) {
	s := newComponentServer(t)
	s.now = func() time.Time { return time.Unix(100, 0) }
	signed := func(payload string) string { return encoded([]byte(payload)) + "." + encoded(s.demoSignature(payload)) }
	for _, v := range []string{"abc", "!.AA", "YQ.!", "YQ.YQ", signed("missing"), signed("invalid:nonce"), signed("110:!"), signed("110:YQ")} {
		rec := labRequest(s, "GET", "/v1/users/demo/factors", &http.Cookie{Name: demoCookieName, Value: v})
		if rec.Code != 401 {
			t.Errorf("unexpected session status %d", rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "https://different.example/", nil))
	if rec.Code != 403 || rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("nonlocal demo session")
	}
	r := httptest.NewRequest("GET", "/", nil)
	if s.identityTrialStatus(r, "oidc", true) != "Not tried" {
		t.Fatal("missing trial marked complete")
	}
	r.AddCookie(&http.Cookie{Name: identityTrialCookieName("oidc"), Value: "!"})
	if s.identityTrialStatus(r, "oidc", true) != "Not tried" {
		t.Fatal("broken trial marked complete")
	}
	s.config.OIDCIssuer, s.config.OIDCClientID = "http://localhost:18084/realms/myscoutee-2fa-lab", "other"
	if s.localKeycloakLogoutURL() != "" {
		t.Fatal("wrong client for lab logout")
	}
	s.config.OIDCClientID, s.config.RPOrigin = "myscoutee-2fa-lab", "https://other.example"
	if s.localKeycloakLogoutURL() != "" {
		t.Fatal("wrong origin for lab logout")
	}
	for _, path := range []string{"/assets/demo.css", "/lab/oidc/start"} {
		if rec := labRequest(s, "POST", path); rec.Code != 404 {
			t.Errorf("%s returned %d", path, rec.Code)
		}
	}
}

func TestComponentOIDCDiscoveryUnavailableAndLogout(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/other", 302) }))
	defer idp.Close()
	s := newComponentServer(t)
	s.config.OIDCIssuer, s.config.OIDCClientID = idp.URL, "local"
	if rec := labRequest(s, "GET", "/lab/oidc/start"); rec.Code != 503 || rec.Header().Get("Set-Cookie") != "" {
		t.Fatal("discovery redirect accepted", rec.Code)
	}
	for _, tc := range []struct {
		purpose, query string
		status         int
	}{
		{"signin", "code=abc", 503}, {"signin", "code=" + strings.Repeat("x", 4097), 400},
		{"logout", "error=interaction_required", 302}, {"logout", "error=login_required", 302}, {"logout", "error=other", 400},
	} {
		raw, err := json.Marshal(oidcFlow{State: "state", Purpose: tc.purpose, Expires: time.Now().Add(time.Minute).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		sealed := s.Store.seal(raw)
		rec := labRequest(s, "GET", "/lab/oidc/callback?state=state&"+tc.query, &http.Cookie{Name: oidcCookie, Value: encoded(sealed)})
		if rec.Code != tc.status || rec.Result().Cookies()[0].MaxAge >= 0 || tc.status == 302 && rec.Header().Get("Location") != "/" {
			t.Fatal("callback", rec.Code)
		}
	}
	if idTokenNonce(nil) != "" {
		t.Fatal("unexpected nonce")
	}
	s.config.OIDCIssuer = "https://example.invalid"
	s.config.OIDCBackchannelOrigin = "http://unreachable.invalid"
	resp, err := s.oidcClient().Get(idp.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 302 {
		t.Fatal("unrelated origin was rewritten")
	}
}

type labSession struct {
	samlsp.SessionProvider
	result samlsp.Session
}

func (p labSession) GetSession(*http.Request) (samlsp.Session, error) { return p.result, nil }

func TestComponentSAMLResultRendersOnlySessionAttributes(t *testing.T) {
	s := newComponentServer(t)
	s.saml = newSAMLLab()
	s.config.SAMLIDPMetadataURL = "%"
	if rec := labRequest(s, "GET", "/lab/saml/metadata"); rec.Code != 503 {
		t.Fatal(rec.Code)
	}
	if rec := labRequest(s, "GET", "/other"); rec.Code != 404 {
		t.Fatal(rec.Code)
	}
	var claims samlsp.JWTSessionClaims
	claims.Subject = "<member>"
	claims.Attributes = samlsp.Attributes{"email": {"member@example.org"}}
	for _, session := range []samlsp.Session{claims, struct{}{}} {
		s.saml.middleware = &samlsp.Middleware{Session: labSession{result: session}}
		rec := labRequest(s, "GET", "/lab/saml/result")
		body := rec.Body.String()
		_, hasClaims := session.(samlsp.JWTSessionClaims)
		if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(body, "<member>") || strings.Contains(body, "&lt;member&gt;") != hasClaims || strings.Contains(body, "member@example.org") != hasClaims {
			t.Fatalf("invalid result for %T", session)
		}
		if got := rec.Result().Cookies(); len(got) != 1 || got[0].Name != identityTrialCookieName("saml") {
			t.Fatalf("trial cookie %v", got)
		}
	}
}

func TestLabRequiresHostOnlySAMLCookieSupport(t *testing.T) {
	setupFailure := errors.New("middleware initialization failed")
	for _, tc := range []struct {
		name       string
		middleware *samlsp.Middleware
		failure    error
		reason     string
	}{
		{"upstream", nil, setupFailure, setupFailure.Error()},
		{"no cookie session", &samlsp.Middleware{}, nil, "unexpected SAML session provider"},
		{"no cookie tracker", &samlsp.Middleware{Session: samlsp.CookieSessionProvider{}}, nil, "unexpected SAML request tracker"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := configureLabSAML(tc.middleware, tc.failure)
			if m != nil || err == nil || err.Error() != tc.reason {
				t.Fatalf("unsupported SAML middleware: %v", err)
			}
		})
	}
}
