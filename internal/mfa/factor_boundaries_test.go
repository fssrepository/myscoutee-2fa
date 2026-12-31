package mfa

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/totp"
)

func TestComponentServerConfigurationAndDemoRoutes(t *testing.T) {
	s := newComponentServer(t)
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"short token", func(c *Config) { c.Token = "short" }},
		{"missing origin", func(c *Config) { c.RPOrigin = "" }},
		{"missing RP", func(c *Config) { c.RPID = "" }},
		{"metadata outside demo", func(c *Config) { c.SAMLIDPMetadataURL = "https://idp.example.org"; c.DemoEnabled = false }},
		{"invalid metadata", func(c *Config) { c.SAMLIDPMetadataURL = "file:///tmp/metadata" }},
		{"backchannel with path", func(c *Config) {
			c.OIDCIssuer = "https://issuer.example.org"
			c.OIDCClientID = "lab"
			c.OIDCRedirectURL = c.RPOrigin + "/lab/oidc/callback"
			c.OIDCBackchannelOrigin = "http://localhost:9000/private"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := s.config
			tc.change(&cfg)
			if _, err := NewServer(s.Store, cfg); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
	cfg := s.config
	cfg.DemoEnabled = false
	cfg.RPName = ""
	disabled, err := NewServer(s.Store, cfg)
	if err != nil || disabled.config.RPName != "MyScoutee" {
		t.Fatalf("default RP name: %v", err)
	}
	for _, item := range []struct{ path, mime string }{{"demo.js", "text/javascript"}, {"demo.css", "text/css"}, {"logo.png", "image/png"}} {
		path := "/assets/" + item.path
		if got := labRequest(s, "GET", path); got.Code != 200 || !strings.HasPrefix(got.Header().Get("Content-Type"), item.mime) || got.Body.Len() == 0 {
			t.Errorf("asset %s returned %d", path, got.Code)
		}
		if got := labRequest(disabled, "GET", path); got.Code != 404 {
			t.Error("demo asset outside demo")
		}
	}
	if rec := labRequest(s, "GET", "/assets/unknown"); rec.Code != 404 {
		t.Error("unknown asset")
	}
	if rec := labRequest(disabled, "GET", "/"); rec.Code != 404 {
		t.Error("demo open")
	}
}

func TestComponentFactorInputValidation(t *testing.T) {
	s := newComponentServer(t)
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"verify", `{"method":"unknown"}`, 400},
		{"verify", `{"method":"recovery_code","code":"short"}`, 400},
		{"verify", `{"method":"totp","code":"12345"}`, 400},
		{"verify", `{"method":"totp","code":"123456","unknown":true}`, 400},
		{"verify", `{}{}`, 400}, {"verify", `{}bad`, 400}, {"verify", strings.Repeat(" ", 65536) + "{}", 400},
		{"totp/confirm", `{"code":"ABC"}`, 400}, {"hotp/confirm", `{"code":"abc"}`, 400},
		{"totp/confirm", `{"code":"123456"}`, 400}, {"hotp/confirm", `{"code":"123456"}`, 400},
		{"recovery-codes/rotate", "", 404}, {"passkeys/authenticate/begin", "", 404},
		{"passkeys/register/finish", "", 400}, {"unknown", "", 404},
	} {
		t.Run(tc.path, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/v1/users/alice/"+tc.path, strings.NewReader(tc.body))
			req.Header.Set("Authorization", "Bearer "+s.config.Token)
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, req)
			if rec.Code != tc.status || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("got %d %s", rec.Code, rec.Body.String())
			}
		})
	}
	for _, path := range []string{"/v1/users/", "/v1/users/invalid!name/factors", "/v1/unknown/alice/factors"} {
		code, body := call(t, s, "GET", path, nil, true, "")
		requireStatus(t, 404, code, body)
	}
}

func TestComponentFactorExpiryAndAttemptWindow(t *testing.T) {
	for _, method := range []string{"totp", "hotp"} {
		t.Run(method, func(t *testing.T) {
			s := newComponentServer(t)
			path := "/v1/users/alice/"
			payload := map[string]string{"code": "123456", "method": method}
			code, data := call(t, s, "POST", path+"verify", payload, true, "")
			requireStatus(t, 200, code, data)
			if data["valid"] != false {
				t.Fatal("unknown user verified")
			}
			code, data = call(t, s, "POST", path+method+"/enrollment", nil, true, "")
			requireStatus(t, 200, code, data)
			table := "users"
			if method == "hotp" {
				table = "hotp"
			}
			if _, err := s.Store.db.Exec("UPDATE " + table + " SET pending_at=1"); err != nil {
				t.Fatal(err)
			}
			confirm := map[string]string{"code": "123456"}
			code, data = call(t, s, "POST", path+method+"/confirm", confirm, true, "")
			requireStatus(t, 400, code, data)
			if data["error"] != "no active enrollment" {
				t.Fatal("expired enrollment accepted")
			}
			if _, err := s.Store.db.Exec("UPDATE attempts SET count=5, started_at=?", time.Now().Unix()); err != nil {
				t.Fatal(err)
			}
			code, data = call(t, s, "POST", path+method+"/confirm", confirm, true, "")
			requireStatus(t, 429, code, data)
			if _, err := s.Store.db.Exec("UPDATE attempts SET started_at=1"); err != nil {
				t.Fatal(err)
			}
			code, data = call(t, s, "POST", path+"verify", payload, true, "")
			requireStatus(t, 200, code, data)
			if data["valid"] != false {
				t.Fatal("enrollment alone activated factor")
			}
		})
	}
}

func TestComponentRecoveryCodeRotationIsAtomicAndBoundToLastFactor(t *testing.T) {
	s := newComponentServer(t)
	for _, id := range []string{"alice", "bob"} {
		if _, err := s.Store.ensureUser(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	a, b := &webauthn.Credential{ID: []byte("first")}, &webauthn.Credential{ID: []byte("second")}
	for _, key := range []*webauthn.Credential{a, b} {
		if err := s.Store.saveCredential(t.Context(), "alice", key, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Store.saveCredential(t.Context(), "bob", a, false); err == nil {
		t.Fatal("other user changed credential")
	}
	code, data := call(t, s, "POST", "/v1/users/alice/recovery-codes/rotate", nil, true, "")
	requireStatus(t, 200, code, data)
	first := data["recovery_codes"].([]any)[0].(string)
	if _, err := s.Store.db.Exec("CREATE TRIGGER reject_code BEFORE INSERT ON recovery_codes BEGIN SELECT RAISE(ABORT,'write failure'); END"); err != nil {
		t.Fatal(err)
	}
	code, data = call(t, s, "POST", "/v1/users/alice/recovery-codes/rotate", nil, true, "")
	requireStatus(t, 500, code, data)
	if ok, err := s.verifyRecovery(t.Context(), "alice", normalizeRecovery(first)); err != nil || !ok {
		t.Fatalf("old codes lost during failed rotation: %v", err)
	}
	code, data = call(t, s, "GET", "/v1/users/alice/factors", nil, true, "")
	requireStatus(t, 200, code, data)
	if len(data["passkeys"].([]any)) != 2 {
		t.Fatal("missing passkeys")
	}
	for _, tc := range []struct {
		user, id      string
		status, count int
	}{
		{"bob", encoded(a.ID), 404, 9}, {"alice", "unknown/id", 404, 9}, {"alice", encoded(a.ID), 200, 9}, {"alice", encoded(b.ID), 200, 0},
	} {
		code, body := call(t, s, http.MethodDelete, "/v1/users/"+tc.user+"/passkeys/"+tc.id, nil, true, "")
		requireStatus(t, tc.status, code, body)
		if n, err := s.Store.remainingCodes(t.Context(), "alice"); err != nil || n != tc.count {
			t.Fatalf("remaining %d, want %d: %v", n, tc.count, err)
		}
	}
}

func TestComponentStorageUnavailableDoesNotReportSuccess(t *testing.T) {
	s := newComponentServer(t)
	if err := s.Store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path string }{
		{"GET", "factors"}, {"POST", "totp/enrollment"}, {"POST", "hotp/enrollment"}, {"POST", "verify"},
		{"POST", "totp/confirm"}, {"POST", "hotp/confirm"}, {"POST", "recovery-codes/rotate"}, {"DELETE", "passkeys/missing"},
	} {
		body := map[string]string{"code": "123456"}
		if tc.path == "verify" {
			body["method"] = "hotp"
		}
		code, data := call(t, s, tc.method, "/v1/users/alice/"+tc.path, body, true, "")
		requireStatus(t, 500, code, data)
		if data["error"] != "storage error" {
			t.Errorf("%s exposed details: %v", tc.path, data)
		}
	}
}
func TestComponentEnrollmentAndPasskeyInputFailures(t *testing.T) {
	s := newFactorFixture(t)
	for _, method := range []string{"totp", "hotp"} {
		code, body := call(t, s, "POST", "/v1/users/alice/"+method+"/confirm", nil, true, "")
		requireStatus(t, 400, code, body)
		for _, issuer := range []string{"", strings.Repeat("x", 5000)} {
			s.config.RPName = issuer
			code, body = call(t, s, "POST", "/v1/users/alice/"+method+"/enrollment", nil, true, "")
			requireStatus(t, 500, code, body)
			if len(body) != 1 || body["error"] == nil {
				t.Fatal("failed enrollment returned secret data")
			}
		}
	}
	s.config.RPName = "Test"
	sealed := s.Store.seal([]byte("not-a-base32-value"))
	execFixture(t, s, "UPDATE users SET pending_secret=?,pending_at=?", sealed, time.Now().Unix())
	code, body := call(t, s, "POST", "/v1/users/alice/totp/confirm", map[string]string{"code": "123456"}, true, "")
	requireStatus(t, 400, code, body)
	if body["error"] != "invalid code" {
		t.Fatal(body)
	}
	s.webauthn.Config.RPID = ""
	code, body = call(t, s, "POST", "/v1/users/alice/passkeys/register/begin", nil, true, "")
	requireStatus(t, 500, code, body)
	if body["error"] != "ceremony failed" {
		t.Fatal(body)
	}
	rec := httptest.NewRecorder()
	s.deletePasskey(rec, httptest.NewRequest("DELETE", "/", nil), "alice", "")
	if rec.Code != 404 {
		t.Fatal("missing credential ID")
	}
	s.config.OIDCIssuer = "https://issuer.example"
	if rec := labRequest(s, "GET", "/lab/oidc/start"); rec.Code != 404 {
		t.Fatal("incomplete OIDC configuration")
	}
}

func TestIncompleteProvisioningQRReturnsWriteError(t *testing.T) {
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "Test", AccountName: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	r, w := io.Pipe()
	defer w.Close()
	r.Close()
	if err := encodeProvisioningQR(w, key); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("QR conversion reported %v", err)
	}
}
