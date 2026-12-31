package mfa

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
)

func execFixture(t *testing.T, s *Server, stmt string, args ...any) {
	t.Helper()
	if _, err := s.Store.db.ExecContext(t.Context(), stmt, args...); err != nil {
		t.Fatal(err)
	}
}
func newFactorFixture(t *testing.T) *Server {
	t.Helper()
	return seedFactorUser(t, newComponentServer(t))
}

// The fault connector opens a second connection using pragma_database_list.
func newFaultFixture(t *testing.T) *Server {
	t.Helper()
	s, _, _ := newFileServer(t)
	return seedFactorUser(t, s)
}

func seedFactorUser(t *testing.T, s *Server) *Server {
	t.Helper()
	if _, err := s.Store.ensureUser(t.Context(), "alice"); err != nil {
		t.Fatal(err)
	}
	return s
}

// Exercise both immediate write errors and errors that surface only on COMMIT.
// Every fixture owns a separate temporary database.
func failWrite(t *testing.T, s *Server, operation string, onCommit bool) {
	t.Helper()
	action := "SELECT RAISE(ABORT,'test write failed')"
	if onCommit {
		execFixture(t, s, "CREATE TABLE deferred_failure(user_id TEXT REFERENCES users(id) DEFERRABLE INITIALLY DEFERRED)")
		action = "INSERT INTO deferred_failure VALUES ('absent')"
	}
	execFixture(t, s, "CREATE TRIGGER fail_write BEFORE "+operation+" BEGIN "+action+"; END")
}
func wantStorageError(t *testing.T, s *Server, method, action string, payload any) {
	t.Helper()
	code, data := call(t, s, method, "/v1/users/alice/"+action, payload, true, "")
	requireStatus(t, 500, code, data)
	if len(data) != 1 || data["error"] != "storage error" {
		t.Fatalf("%s leaked failure data %v", action, data)
	}
}

func TestComponentStoreOpenFailures(t *testing.T) {
	dir := t.TempDir()
	key := make([]byte, 32)
	for _, size := range []int{0, 16, 24, 31, 33} {
		path := filepath.Join(dir, "missing.db")
		if store, err := OpenStore(path, make([]byte, size)); err == nil {
			store.Close()
			t.Fatalf("accepted %d-byte key", size)
		}
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("opened storage with a %d-byte key: %v", size, err)
		}
	}
	file := filepath.Join(dir, "bad.db")
	if err := os.WriteFile(file, []byte(strings.Repeat("broken database", 30)), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		key        []byte
	}{

		{"not directory", filepath.Join(file, "child.db"), key},
		{"directory", dir, key}, {"damaged database", file, key},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if store, err := OpenStore(tc.path, tc.key); err == nil {
				store.Close()
				t.Fatal("invalid store accepted")
			}
		})
	}
	for _, stmt := range []string{"DROP TABLE meta; CREATE TABLE meta (k text primary key)", "UPDATE meta SET v=? WHERE k='key_check'"} {
		s, path, k := newFileServer(t)
		if strings.Contains(stmt, "?") {
			wrong := s.Store.seal([]byte("unexpected format"))
			execFixture(t, s, stmt, wrong)
		} else {
			execFixture(t, s, stmt)
		}
		if err := s.Store.Close(); err != nil {
			t.Fatal(err)
		}
		if store, err := OpenStore(path, k); err == nil {
			store.Close()
			t.Fatal("invalid key check accepted")
		}
	}
}

func TestComponentFactorStorageFailureResponses(t *testing.T) {
	for _, tc := range []struct{ name, stmt, method, action string }{
		{"factor lookup", "DROP TABLE hotp", "GET", "factors"},
		{"passkeys", "DROP TABLE credentials", "GET", "factors"},
		{"bad timestamp", "INSERT INTO credentials VALUES ('test','alice','{}','invalid')", "GET", "factors"},
		{"passkey read", "DROP TABLE credentials; CREATE VIEW credentials AS SELECT 'alice' user_id, 'key' id, abs(-9223372036854775808) created_at", "GET", "factors"},
		{"code count", "DROP TABLE recovery_codes", "GET", "factors"},
		{"factor check", "DROP TABLE hotp", "POST", "recovery-codes/rotate"},
		{"passkey ceremony", "DROP TABLE ceremonies", "POST", "passkeys/register/begin"},
		{"passkey deletion", "DROP TABLE credentials", "DELETE", "passkeys/missing"},
		{"totp update", "CREATE TRIGGER broken BEFORE UPDATE OF pending_secret ON users BEGIN SELECT RAISE(ABORT,'fail'); END", "POST", "totp/enrollment"},
		{"hotp insert", "DROP TABLE hotp", "POST", "hotp/enrollment"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFactorFixture(t)
			execFixture(t, s, tc.stmt)
			wantStorageError(t, s, tc.method, tc.action, nil)
		})
	}
}

func TestComponentResetDemoFailureDoesNotClearSession(t *testing.T) {
	for _, op := range []string{"closed", "DELETE ON users", "DELETE ON attempts", "commit"} {
		t.Run(op, func(t *testing.T) {
			s := newComponentServer(t)
			if _, err := s.Store.ensureUser(t.Context(), "demo"); err != nil {
				t.Fatal(err)
			}
			execFixture(t, s, "INSERT INTO attempts VALUES('demo',1,1)")
			cookies := labRequest(s, "GET", "/").Result().Cookies()
			switch op {
			case "closed":
				s.Store.Close()
			case "commit":
				failWrite(t, s, "DELETE ON attempts", true)
			default:
				failWrite(t, s, op, false)
			}
			rec := labRequest(s, "DELETE", "/v1/users/demo/lab-reset", cookies...)
			if rec.Code != 500 || rec.Header().Get("Set-Cookie") != "" || !strings.Contains(rec.Body.String(), "storage error") {
				t.Fatalf("reset returned %d %v", rec.Code, rec.Body)
			}
			if op != "closed" && op != "commit" {
				if _, err := s.Store.loadUser(t.Context(), "demo"); err != nil {
					t.Fatal("partial reset", err)
				}
			}
		})
	}
}

func TestComponentEnrollmentPersistenceFailures(t *testing.T) {
	for _, method := range []string{"totp", "hotp"} {
		for _, failure := range []string{"unreadable", "missing secret", "invalid data", "write", "recovery delete", "recovery insert", "commit"} {
			t.Run(method+"/"+failure, func(t *testing.T) {
				s := newFactorFixture(t)
				now := time.Unix(1760000000, 0)
				s.now = func() time.Time { return now }
				table, field := "users", "totp_secret"
				status, data := call(t, s, "POST", "/v1/users/alice/"+method+"/enrollment", nil, true, "")
				requireStatus(t, 200, status, data)
				secret := data["secret"].(string)
				var code string
				var err error
				if method == "hotp" {
					table, field = "hotp", "secret"
					code, err = hotp.GenerateCode(secret, 0)
				} else {
					code, err = totp.GenerateCode(secret, now)
				}
				if err != nil {
					t.Fatal(err)
				}
				execFixture(t, s, "INSERT INTO recovery_codes VALUES('alice',?)", codeHash("OLD"))
				payload := map[string]string{"code": code}
				switch failure {
				case "unreadable":
					execFixture(t, s, "UPDATE "+table+" SET pending_at='invalid'")
				case "missing secret":
					execFixture(t, s, "UPDATE "+table+" SET pending_secret=NULL")
					status, body := call(t, s, "POST", "/v1/users/alice/"+method+"/confirm", payload, true, "")
					requireStatus(t, 400, status, body)
					if body["error"] != "no active enrollment" {
						t.Fatal(body)
					}
					return
				case "invalid data":
					execFixture(t, s, "UPDATE "+table+" SET pending_secret=x'00'")
				case "write":
					failWrite(t, s, "UPDATE OF "+field+" ON "+table, false)
				case "recovery delete":
					failWrite(t, s, "DELETE ON recovery_codes", false)
				case "recovery insert", "commit":
					failWrite(t, s, "INSERT ON recovery_codes", failure == "commit")
				}
				wantStorageError(t, s, "POST", method+"/confirm", payload)
				var inactive, old bool
				if err := s.Store.db.QueryRow("SELECT "+field+" IS NULL, EXISTS(SELECT 1 FROM recovery_codes WHERE hash=?) FROM "+table, codeHash("OLD")).Scan(&inactive, &old); err != nil || !inactive || !old {
					t.Fatalf("failed activation persisted: inactive=%v old codes=%v err=%v", inactive, old, err)
				}
			})
		}
	}
}

func TestComponentFactorVerificationRequiresCommittedCounter(t *testing.T) {
	for _, method := range []string{"totp", "hotp"} {
		for _, failure := range []string{"data", "counter", "write", "lost update", "unknown count", "cancel"} {
			t.Run(method+"/"+failure, func(t *testing.T) {
				s := newFaultFixture(t)
				now := time.Unix(1760000000, 0)
				s.now = func() time.Time { return now }
				const secret = "JBSWY3DPEHPK3PXP"
				sealed := s.Store.seal([]byte(secret))
				if failure == "data" {
					sealed = []byte{0}
				}
				table, field := "users", "last_step"
				verify := s.verifyTOTP
				var code string
				var err error
				if method == "hotp" {
					verify = s.verifyHOTP
					table, field = "hotp", "counter"
					execFixture(t, s, "INSERT INTO hotp(user_id,secret) VALUES('alice',?)", sealed)
					code, err = hotp.GenerateCode(secret, 0)
				} else {
					execFixture(t, s, "UPDATE users SET totp_secret=?", sealed)
					code, err = totp.GenerateCode(secret, now)
				}
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				switch failure {
				case "counter":
					execFixture(t, s, "UPDATE "+table+" SET "+field+"='unknown'")
				case "write":
					failWrite(t, s, "UPDATE OF "+field+" ON "+table, false)
				case "cancel":
					cancel()
				case "unknown count":
					useFaultySQLite(t, s, unknownCount)
				case "lost update":
					execFixture(t, s, "CREATE TRIGGER concurrent_update BEFORE UPDATE OF "+field+" ON "+table+" BEGIN SELECT RAISE(IGNORE); END")
				}
				valid, err := verify(ctx, "alice", code)
				if valid || (err == nil) != (failure == "lost update") {
					t.Fatalf("valid=%v error=%v", valid, err)
				}
				if failure == "unknown count" {
					var saved int64
					if err := s.Store.db.QueryRow("SELECT " + field + " FROM " + table).Scan(&saved); err != nil || saved > 0 {
						t.Fatal("counter committed without acknowledgement", saved, err)
					}
				}
			})
		}
	}
}

func TestComponentAttemptAndRecoveryWriteErrors(t *testing.T) {
	for _, stmt := range []string{"DROP TABLE attempts", "CREATE TRIGGER broken BEFORE INSERT ON attempts BEGIN SELECT RAISE(ABORT,'fail'); END", "DROP TABLE recovery_codes"} {
		s := newFactorFixture(t)
		execFixture(t, s, stmt)
		wantStorageError(t, s, "POST", "verify", map[string]string{"method": "recovery_code", "code": strings.Repeat("A", 32)})
	}
	if _, ok := matchTOTP("123456", "!", -2, time.Unix(0, 0)); ok {
		t.Fatal("invalid factor accepted")
	}
}

func TestComponentRecoveryCodesAndPasskeyDeletion(t *testing.T) {
	for _, scenario := range []string{"active totp", "active hotp", "factor lookup", "delete codes", "delete commit", "rotation commit"} {
		t.Run(scenario, func(t *testing.T) {
			s := newFactorFixture(t)
			if err := s.Store.saveCredential(t.Context(), "alice", &webauthn.Credential{ID: []byte("key")}, true); err != nil {
				t.Fatal(err)
			}
			execFixture(t, s, "INSERT INTO recovery_codes VALUES('alice',?)", codeHash("OLD"))
			method, action := http.MethodDelete, "passkeys/"+encoded([]byte("key"))
			switch scenario {
			case "active totp":
				execFixture(t, s, "UPDATE users SET totp_secret=x'11'")
			case "active hotp":
				execFixture(t, s, "INSERT INTO hotp(user_id,secret) VALUES('alice',x'11')")
			case "factor lookup":
				execFixture(t, s, "DROP TABLE hotp")
			case "delete codes", "delete commit":
				failWrite(t, s, "DELETE ON recovery_codes", scenario == "delete commit")
			case "rotation commit":
				failWrite(t, s, "INSERT ON recovery_codes", true)
				method, action = http.MethodPost, "recovery-codes/rotate"
			}
			if strings.HasPrefix(scenario, "active") {
				code, data := call(t, s, method, "/v1/users/alice/"+action, nil, true, "")
				requireStatus(t, 200, code, data)
				if n, err := s.Store.remainingCodes(t.Context(), "alice"); err != nil || n != 1 {
					t.Fatalf("code count %d, %v", n, err)
				}
				code, data = call(t, s, "POST", "/v1/users/alice/recovery-codes/rotate", nil, true, "")
				requireStatus(t, 200, code, data)
			} else {
				wantStorageError(t, s, method, action, nil)
				u, err := s.Store.loadUser(t.Context(), "alice")
				if err != nil || len(u.Credentials) != 1 {
					t.Fatal("lost credential", err)
				}
			}
		})
	}
}

func TestComponentCredentialAndCeremonyStorage(t *testing.T) {
	for _, failure := range []string{"expired", "delete", "commit", "cancel", "damaged", "missing table"} {
		t.Run(failure, func(t *testing.T) {
			s := newFactorFixture(t)
			store := s.Store
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if err := store.saveCeremony(ctx, "id", "alice", "register", &webauthn.SessionData{}); err != nil {
				t.Fatal(err)
			}
			switch failure {
			case "expired":
				execFixture(t, s, "UPDATE ceremonies SET expires_at=1")
			case "cancel":
				cancel()
			case "delete", "commit":
				failWrite(t, s, "DELETE ON ceremonies", failure == "commit")
			case "damaged", "missing table":
				if failure == "damaged" {
					execFixture(t, s, "INSERT INTO credentials VALUES ('test','alice','invalid',1)")
				} else {
					execFixture(t, s, "DROP TABLE credentials")
					if err := store.saveCredential(ctx, "alice", &webauthn.Credential{}, false); err == nil {
						t.Fatal("credential update appeared successful")
					}
				}
				code, data := call(t, s, "POST", "/v1/users/alice/passkeys/register/finish", nil, true, "id")
				requireStatus(t, 404, code, data)
				return
			}
			if _, err := store.takeCeremony(ctx, "id", "alice", "register"); err == nil {
				t.Fatal("unavailable ceremony accepted")
			}
			if failure == "expired" {
				if _, err := store.takeCeremony(ctx, "id", "alice", "register"); err == nil || strings.Contains(err.Error(), "expired") {
					t.Fatal("expired ceremony not consumed", err)
				}
			}
		})
	}
	s := newFactorFixture(t)
	if err := s.Store.saveCeremony(t.Context(), "bad", "alice", "register", &webauthn.SessionData{Expires: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}); err == nil {
		t.Fatal("unserializable session persisted")
	}
}

func TestComponentStoredCredentialRejectsInvalidSQLiteTypes(t *testing.T) {
	s := newFactorFixture(t)
	execFixture(t, s, "INSERT INTO credentials VALUES ('test','alice',?,1)", `{"id":"AQ=="}`)
	u, err := s.Store.loadUser(t.Context(), "alice")
	if err != nil || len(u.Credentials) != 1 || !slices.Equal(u.Credentials[0].ID, []byte{1}) {
		t.Fatalf("text credential: %v", err)
	}
	execFixture(t, s, "UPDATE credentials SET value=42")
	if _, err := s.Store.loadUser(t.Context(), "alice"); err == nil || !strings.Contains(err.Error(), "invalid WebAuthn storage type") {
		t.Fatalf("wrong storage type: %v", err)
	}
}

// Use the real schema and transaction code. SQLite cannot normally report
// an unknown update count or a disconnected cursor on a local database.
type sqliteFault int

const (
	unknownCount sqliteFault = iota
	lostCursor
	failedConfirmation
)

type faultConnector struct {
	driver driver.Driver
	path   string
	fault  sqliteFault
}

func (c faultConnector) Driver() driver.Driver { return c.driver }
func (c faultConnector) Connect(context.Context) (driver.Conn, error) {
	conn, err := c.driver.Open(c.path)
	if err != nil {
		return nil, err
	}
	return &faultConn{Conn: conn, fault: c.fault}, nil
}

type faultConn struct {
	driver.Conn
	fault    sqliteFault
	attempts int
}

func (c *faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	c.attempts++
	if c.fault == failedConfirmation && c.attempts == 2 {
		return nil, errors.New("connection lost after recording attempt")
	}
	return c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
}
func (c *faultConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	result, err := c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
	if c.fault == unknownCount && err == nil && strings.HasPrefix(query, "UPDATE ") {
		return driver.ResultNoRows, nil
	}
	return result, err
}

type interruptedKeys struct{ driver.Rows }

func (r interruptedKeys) Next([]driver.Value) error { return errors.New("passkey cursor interrupted") }

func (c *faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
	if c.fault == lostCursor && err == nil && strings.Contains(query, "FROM credentials") {
		return interruptedKeys{rows}, nil
	}
	return rows, err
}

func useFaultySQLite(t *testing.T, s *Server, fault sqliteFault) {
	t.Helper()
	original := s.Store.db
	var path string
	if err := original.QueryRow("SELECT file FROM pragma_database_list WHERE name='main'").Scan(&path); err != nil {
		t.Fatal(err)
	}
	db := sql.OpenDB(faultConnector{original.Driver(), path, fault})
	db.SetMaxOpenConns(1)
	s.Store.db = db
	t.Cleanup(func() { s.Store.db = original; db.Close() })
}

func TestComponentFactorConfirmationCannotSkipStorageAcknowledgement(t *testing.T) {
	for _, method := range []string{"totp", "hotp"} {
		t.Run(method, func(t *testing.T) {
			s := newFaultFixture(t)
			useFaultySQLite(t, s, failedConfirmation)
			wantStorageError(t, s, "POST", method+"/confirm", map[string]string{"code": "123456"})
			var count int
			if err := s.Store.db.QueryRow("SELECT count FROM attempts WHERE user_id='alice'").Scan(&count); err != nil || count != 1 {
				t.Fatal("attempt count", count, err)
			}
		})
	}
	t.Run("interrupted credential list", func(t *testing.T) {
		s := newFaultFixture(t)
		useFaultySQLite(t, s, lostCursor)
		wantStorageError(t, s, "GET", "factors", nil)
	})
	t.Run("unavailable credential update count", func(t *testing.T) {
		s := newFaultFixture(t)
		credential := &webauthn.Credential{ID: []byte("test")}
		if err := s.Store.saveCredential(t.Context(), "alice", credential, true); err != nil {
			t.Fatal(err)
		}
		useFaultySQLite(t, s, unknownCount)
		if err := s.Store.saveCredential(t.Context(), "alice", credential, false); err == nil {
			t.Fatal("missing row count was treated as successful")
		}
	})
}
