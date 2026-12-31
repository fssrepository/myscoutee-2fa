package mfa

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"
)

func labRequest(s *Server, method, path string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, s.config.RPOrigin+path, nil)
	for _, cookie := range cookies {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

// Serve discovery, key discovery and token exchange on loopback. Keep the public
// issuer in both the redirect and the signed ID token, as in the Keycloak lab.
func TestComponentOIDCDiscoveryAndCallback(t *testing.T) {
	const issuer = "http://localhost:18084/realms/myscoutee-2fa-lab"
	const clientID = "myscoutee-2fa-lab"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var expected atomic.Pointer[oidcFlow]
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/realms/myscoutee-2fa-lab/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
		case "/realms/myscoutee-2fa-lab/keys":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, Use: "sig", Algorithm: "RS256"}}})
		case "/realms/myscoutee-2fa-lab/token":
			flow := expected.Load()
			if flow == nil || r.Method != "POST" || r.FormValue("code_verifier") != flow.Verifier {
				t.Error("wrong proof of the original request")
				http.Error(w, "invalid request", 400)
				return
			}
			nonce := flow.Nonce
			switch r.FormValue("code") {
			case "bad-token", "empty-token":
				value := ""
				if r.FormValue("code") == "bad-token" {
					value = "malformed"
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "lab", "id_token": value})
				return
			case "no-token":
				fmt.Fprint(w, `{"access_token":"lab"}`)
				return
			case "rejected":
				http.Error(w, "denied", 400)
				return
			case "wrong-nonce":
				nonce = "not-the-expected-value"
			}
			claims := map[string]any{"iss": issuer, "sub": "alice", "aud": clientID, "exp": time.Now().Add(time.Minute).Unix(), "nonce": nonce, "preferred_username": "A <member>", "email": "a@example.org"}
			if r.FormValue("code") == "bad-claims" {
				claims["email"] = 42
			}
			signed, err := jwt.Signed(signer).Claims(claims).Serialize()
			if err != nil {
				t.Error(err)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "lab", "id_token": signed})
		default:
			t.Errorf("unknown lab route %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer idp.Close()
	base := newComponentServer(t)
	cfg := base.config
	cfg.OIDCIssuer, cfg.OIDCClientID, cfg.OIDCRedirectURL, cfg.OIDCBackchannelOrigin = issuer, clientID, cfg.RPOrigin+"/lab/oidc/callback", idp.URL
	s, err := NewServer(base.Store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("encoding failure sets no cookie or redirect", func(t *testing.T) {
		encode := s.encodeOIDCFlow
		t.Cleanup(func() { s.encodeOIDCFlow = encode })
		s.encodeOIDCFlow = func(oidcFlow) ([]byte, error) { return nil, errors.New("private encoding detail") }
		response := labRequest(s, "GET", "/lab/oidc/start")
		if response.Code != 500 || len(response.Result().Cookies()) != 0 || response.Header().Get("Location") != "" || strings.Contains(response.Body.String(), "private encoding detail") {
			t.Fatalf("unexpected identity response: %d", response.Code)
		}
	})
	for _, tc := range []struct {
		path, code string
		status     int
	}{
		{"start", "ok", 200}, {"start", "bad-token", 400}, {"start", "empty-token", 400}, {"start", "bad-claims", 400},
		{"start", "no-token", 400}, {"start", "wrong-nonce", 400}, {"start", "rejected", 400}, {"start", "", 400}, {"logout", "ok", 302},
	} {
		t.Run(tc.path+"_"+tc.code, func(t *testing.T) {
			start := labRequest(s, "GET", "/lab/oidc/"+tc.path)
			loc, err := url.Parse(start.Header().Get("Location"))
			cookies := start.Result().Cookies()
			if err != nil || start.Code != 302 || len(cookies) != 1 || loc.Host != "localhost:18084" || loc.Path != "/realms/myscoutee-2fa-lab/auth" || start.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("invalid start %d %v", start.Code, err)
			}
			c := cookies[0]
			if c.Name != oidcCookie || c.Path != "/lab/oidc" || c.MaxAge != 300 || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode {
				t.Fatal("wrong OIDC cookie scope")
			}
			sealed, err := base64.RawURLEncoding.DecodeString(c.Value)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := s.Store.open(sealed)
			var flow oidcFlow
			if err != nil || json.Unmarshal(raw, &flow) != nil {
				t.Fatal("invalid OIDC flow")
			}
			expected.Store(&flow)
			q := loc.Query()
			if flow.State == "" || flow.Nonce == "" || flow.State != q.Get("state") || flow.Nonce != q.Get("nonce") || q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(flow.Verifier) || q.Get("redirect_uri") != cfg.OIDCRedirectURL || (q.Get("prompt") == "none") != (tc.path == "logout") {
				t.Fatal("invalid authorization parameters")
			}
			rec := labRequest(s, "GET", "/lab/oidc/callback?state="+url.QueryEscape(flow.State)+"&code="+tc.code, c)
			response := rec.Result().Cookies()
			if rec.Code != tc.status || len(response) == 0 || response[0].Name != oidcCookie || response[0].MaxAge >= 0 {
				t.Fatalf("callback %d, expected %d and expired cookie", rec.Code, tc.status)
			}
			switch tc.status {
			case 200:
				if len(response) != 2 || response[1].Name != identityTrialCookieName("oidc") || !strings.Contains(rec.Body.String(), "A &lt;member&gt;") || rec.Header().Get("Cache-Control") != "no-store" {
					t.Fatal("wrong identity trial result")
				}
			case 302:
				if !strings.HasPrefix(rec.Header().Get("Location"), issuer+"/protocol/openid-connect/logout?") {
					t.Fatal("wrong sign out location")
				}
			default:
				if len(response) != 1 {
					t.Fatal("unsuccessful flow marked complete")
				}
			}
		})
	}
}

func TestComponentOIDCRejectsMissingOrExpiredFlow(t *testing.T) {
	s := newComponentServer(t)
	s.config.OIDCIssuer, s.config.OIDCClientID = "https://issuer.invalid", "client"
	for _, tc := range []struct{ name, value string }{
		{"missing", ""}, {"invalid encoding", "!"}, {"invalid envelope", "Zg"}, {"expired", `{"state":"expected","purpose":"signin","expires":1}`},
		{"invalid JSON", "{"}, {"missing state", `{"purpose":"signin","expires":4102444800}`},
		{"state mismatch", `{"state":"other","purpose":"signin","expires":4102444800}`},
		{"unknown purpose", `{"state":"expected","purpose":"other","expires":4102444800}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value := tc.value
			if strings.HasPrefix(value, "{") {
				raw := s.Store.seal([]byte(value))
				value = base64.RawURLEncoding.EncodeToString(raw)
			}
			var cookies []*http.Cookie
			if value != "" {
				cookies = append(cookies, &http.Cookie{Name: oidcCookie, Value: value})
			}
			rec := labRequest(s, "GET", "/lab/oidc/callback?state=expected", cookies...)
			if rec.Code != 400 || rec.Result().Cookies()[0].MaxAge >= 0 {
				t.Fatal("invalid flow retained")
			}
		})
	}
	if rec := labRequest(s, "GET", "/lab/oidc/logout"); rec.Code != 404 {
		t.Fatal("local logout available for other providers")
	}
}

func TestComponentSAMLMetadataAndRequestTracking(t *testing.T) {
	var calls atomic.Int32
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "unavailable", 503)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/metadata", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.org">
<IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.org/sso"/>
</IDPSSODescriptor></EntityDescriptor>`)
	}))
	defer idp.Close()
	base := newComponentServer(t)
	cfg := base.config
	cfg.SAMLIDPMetadataURL = idp.URL
	s, err := NewServer(base.Store, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"POST", "metadata", 405}, {"GET", "acs", 405}, {"GET", "unknown", 404}, {"GET", "metadata", 503}, {"GET", "metadata", 200}, {"GET", "metadata", 200}, {"POST", "acs", 400}, {"GET", "result", 302},
	} {
		rec := labRequest(s, tc.method, "/lab/saml/"+tc.path)
		if rec.Code != tc.status {
			t.Fatalf("%s %s returned %d, expected %d", tc.method, tc.path, rec.Code, tc.status)
		}
		switch rec.Code {
		case 200:
			if !strings.Contains(rec.Body.String(), cfg.RPOrigin+"/lab/saml/acs") || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment") || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("incorrect SP metadata")
			}
		case 302:
			u, err := url.Parse(rec.Header().Get("Location"))
			if err != nil || u.Host != "idp.example.org" || u.Query().Get("SAMLRequest") == "" {
				t.Fatal("missing authentication request")
			}
			tracker := s.saml.middleware.RequestTracker
			req := httptest.NewRequest("POST", cfg.RPOrigin+"/lab/saml/acs", nil)
			w := httptest.NewRecorder()
			if tracker.StopTrackingRequest(w, req, "absent") == nil {
				t.Fatal("unknown request accepted")
			}
			for _, cookie := range rec.Result().Cookies() {
				req.AddCookie(cookie)
			}
			if err := tracker.StopTrackingRequest(w, req, u.Query().Get("RelayState")); err != nil {
				t.Fatal(err)
			}
			expired := w.Result().Cookies()
			if len(expired) != 1 || expired[0].Domain != "" || expired[0].Path != "/lab/saml/acs" || expired[0].MaxAge >= 0 {
				t.Fatal("tracking cookie not expired on original host and path")
			}
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("metadata requests %d", calls.Load())
	}
	t.Run("metadata redirects are never followed", func(t *testing.T) {
		redirectCfg := cfg
		redirectCfg.SAMLIDPMetadataURL += "/redirect"
		redirected, err := NewServer(base.Store, redirectCfg)
		if err != nil {
			t.Fatal(err)
		}
		before := calls.Load()
		rec := labRequest(redirected, "GET", "/lab/saml/metadata")
		if rec.Code != http.StatusServiceUnavailable || redirected.saml.middleware != nil || calls.Load() != before+1 {
			t.Fatalf("metadata redirect returned %d after %d requests", rec.Code, calls.Load()-before)
		}
	})
	for _, step := range []string{"key generation", "serial number", "issuer", "invalid certificate"} {
		t.Run(step, func(t *testing.T) {
			s.saml = newSAMLLab()
			lab := s.saml
			key, serial, issue := lab.generateKey, lab.generateSerial, lab.issueCertificate
			sourceFailure := errors.New("private certificate detail")
			switch step {
			case "key generation":
				s.saml.generateKey = func() (*rsa.PrivateKey, error) { return nil, sourceFailure }
			case "serial number":
				s.saml.generateSerial = func() (*big.Int, error) { return nil, sourceFailure }
			case "issuer":
				s.saml.issueCertificate = func(*x509.Certificate, *rsa.PrivateKey) ([]byte, error) { return nil, sourceFailure }
			case "invalid certificate":
				s.saml.issueCertificate = func(*x509.Certificate, *rsa.PrivateKey) ([]byte, error) { return []byte("truncated"), nil }
			}
			rec := labRequest(s, "GET", "/lab/saml/metadata")
			if rec.Code != 503 || s.saml.middleware != nil || len(rec.Result().Cookies()) != 0 || strings.Contains(rec.Body.String(), sourceFailure.Error()) {
				t.Fatalf("invalid SAML setup leaked or cached on %s: %d", step, rec.Code)
			}
			lab.generateKey, lab.generateSerial, lab.issueCertificate = key, serial, issue
			retry := labRequest(s, "GET", "/lab/saml/metadata")
			if retry.Code != http.StatusOK || lab.middleware == nil {
				t.Fatalf("metadata retry after %s failed with %d", step, retry.Code)
			}
		})
	}
	s.saml = newSAMLLab()
	s.config.RPOrigin = "http://["
	if m, err := s.samlMiddleware(httptest.NewRequest("GET", "/lab/saml/metadata", nil)); err == nil || m != nil || s.saml.middleware != nil {
		t.Fatal("cached middleware with invalid origin")
	}
}
