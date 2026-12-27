package main

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHealthcheckExitCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	prev, args := exitProcess, os.Args
	defer func() { exitProcess, os.Args = prev, args }()
	os.Args = []string{"myscoutee-2fa", "healthcheck"}
	for _, tc := range []struct {
		url  string
		want int
	}{{srv.URL + "/healthz", 0}, {srv.URL + "/fail", 1}, {":bad url", 1}, {"local://unavailable", 1}} {
		t.Setenv("MFA_HEALTH_URL", tc.url)
		got := -1
		exitProcess = func(code int) { got = code }
		main()
		if got != tc.want {
			t.Errorf("%s returned %d, want %d", tc.url, got, tc.want)
		}
	}
}

func TestServiceStartup(t *testing.T) {
	for _, name := range []string{"RP_ID", "RP_ORIGIN", "RP_NAME", "DEMO_ENABLED", "OIDC_ISSUER", "OIDC_CLIENT_ID", "OIDC_REDIRECT_URL", "OIDC_BACKCHANNEL_ORIGIN", "SAML_IDP_METADATA_URL", "LISTEN_ADDR", "API_TOKEN"} {
		t.Setenv("MFA_"+name, "")
	}
	t.Setenv("MFA_DB_PATH", filepath.Join(t.TempDir(), "mfa.db"))
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, value := range []string{"!", "AAAA", key} {
		t.Setenv("MFA_ENCRYPTION_KEY", value)
		if got := run(nil, nil); got != 1 {
			t.Fatal("invalid configuration reached listener")
		}
	}
	t.Setenv("MFA_API_TOKEN", strings.Repeat("x", 32))
	for _, tc := range []struct {
		args []string
		err  error
		want int
	}{{nil, nil, 0}, {[]string{"serve"}, errors.New("bind failed"), 1}} {
		called := false
		got := run(tc.args, func(s *http.Server) error {
			called = true
			if s.Addr != "127.0.0.1:18083" || s.ReadHeaderTimeout != 5*time.Second {
				t.Fatalf("unexpected listener %v", s)
			}
			w := httptest.NewRecorder()
			s.Handler.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) {
				t.Fatal(w.Body.String())
			}
			return tc.err
		})
		if !called || got != tc.want {
			t.Fatalf("listener called=%v, status %d", called, got)
		}
	}
}
