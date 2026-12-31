package mfa

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	_ "modernc.org/sqlite"
)

type Store struct {
	db   *sql.DB
	aead cipher.AEAD
}

type user struct {
	ID          string
	Handle      []byte
	Credentials []webauthn.Credential
}

func (u user) WebAuthnID() []byte                         { return u.Handle }
func (u user) WebAuthnName() string                       { return u.ID }
func (u user) WebAuthnDisplayName() string                { return u.ID }
func (u user) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

func storeCipher(key []byte) (cipher.AEAD, error) {
	// NewCipher also accepts 16- and 24-byte keys. This store requires exactly 32.
	block, err := aes.NewCipher(key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("MFA_ENCRYPTION_KEY must decode to exactly 32 bytes")
	}
	return cipher.NewGCM(block)
}

func openStoreFile(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	file.Close()
	return sql.Open("sqlite", path)
}

func OpenStore(path string, key []byte) (*Store, error) {
	aead, err := storeCipher(key)
	if err != nil {
		return nil, err
	}
	db, err := openStoreFile(path)
	if err != nil {
		return nil, err
	}
	return initializeStore(db, aead)
}

func initializeStore(db *sql.DB, aead cipher.AEAD) (*Store, error) {
	db.SetMaxOpenConns(1)
	s := &Store{db: db, aead: aead}
	for _, q := range []string{
		`PRAGMA foreign_keys=ON`, `PRAGMA journal_mode=WAL`, `PRAGMA busy_timeout=5000`,
		`CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, handle BLOB NOT NULL UNIQUE, totp_secret BLOB, pending_secret BLOB, pending_at INTEGER NOT NULL DEFAULT 0, last_step INTEGER NOT NULL DEFAULT -1)`,
		`CREATE TABLE IF NOT EXISTS hotp (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, secret BLOB, pending_secret BLOB, pending_at INTEGER NOT NULL DEFAULT 0, counter INTEGER NOT NULL DEFAULT 0)`,
		`CREATE TABLE IF NOT EXISTS credentials (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, value BLOB NOT NULL, created_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS recovery_codes (user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, hash BLOB NOT NULL, PRIMARY KEY(user_id,hash))`,
		`CREATE TABLE IF NOT EXISTS ceremonies (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, data BLOB NOT NULL, expires_at INTEGER NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS attempts (user_id TEXT PRIMARY KEY, started_at INTEGER NOT NULL, count INTEGER NOT NULL)`,
	} {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, err
		}
	}
	var sentinel []byte
	err := db.QueryRow(`SELECT v FROM meta WHERE k='key_check'`).Scan(&sentinel)
	if errors.Is(err, sql.ErrNoRows) {
		sentinel = s.seal([]byte("myscoutee-2fa"))
		_, err = db.Exec(`INSERT INTO meta(k,v) VALUES('key_check',?)`, sentinel)
	} else if err == nil {
		var plain []byte
		plain, err = s.open(sentinel)
		if err == nil && string(plain) != "myscoutee-2fa" {
			err = errors.New("encryption key does not match database")
		}
	}
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("database encryption check: %w", err)
	}
	return s, nil
}
func (s *Store) Close() error { return s.db.Close() }
func (s *Store) seal(plain []byte) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	rand.Read(nonce)
	return s.aead.Seal(nonce, nonce, plain, nil)
}
func (s *Store) open(value []byte) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(value) < n {
		return nil, errors.New("invalid ciphertext")
	}
	return s.aead.Open(nil, value[:n], value[n:], nil)
}
func randomID(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
func (s *Store) ensureUser(ctx context.Context, id string) (user, error) {
	h := make([]byte, 32)
	rand.Read(h)
	if _, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO users(id,handle) VALUES(?,?)`, id, h); err != nil {
		return user{}, err
	}
	return s.loadUser(ctx, id)
}
func (s *Store) loadUser(ctx context.Context, id string) (user, error) {
	u := user{ID: id}
	if err := s.db.QueryRowContext(ctx, `SELECT handle FROM users WHERE id=?`, id).Scan(&u.Handle); err != nil {
		return user{}, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT value FROM credentials WHERE user_id=? ORDER BY created_at`, id)
	if err != nil {
		return user{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var c webauthn.Credential
		if err := rows.Scan(webAuthnJSON{&c}); err != nil {
			return user{}, err
		}
		u.Credentials = append(u.Credentials, c)
	}
	return u, rows.Err()
}

// SQLite stores the WebAuthn records as JSON blobs. Older records can also
// be returned as text. Reject other storage types before using a credential.
type webAuthnJSON struct{ value any }

func (j webAuthnJSON) Value() (driver.Value, error) {
	return json.Marshal(j.value)
}
func (j webAuthnJSON) Scan(src any) error {
	switch data := src.(type) {
	case []byte:
		return json.Unmarshal(data, j.value)
	case string:
		return json.Unmarshal([]byte(data), j.value)
	default:
		return fmt.Errorf("invalid WebAuthn storage type %T", src)
	}
}

func (s *Store) saveCredential(ctx context.Context, id string, c *webauthn.Credential, registration bool) error {
	b := webAuthnJSON{c}
	credentialID := base64.RawURLEncoding.EncodeToString(c.ID)
	if registration {
		_, err := s.db.ExecContext(ctx, `INSERT INTO credentials(id,user_id,value,created_at) VALUES(?,?,?,?)`, credentialID, id, b, time.Now().Unix())
		return err
	}
	result, err := s.db.ExecContext(ctx, `UPDATE credentials SET value=? WHERE id=? AND user_id=?`, b, credentialID, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("credential owner changed")
	}
	return nil
}
func (s *Store) saveCeremony(ctx context.Context, id, uid, kind string, session *webauthn.SessionData) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO ceremonies(id,user_id,kind,data,expires_at) VALUES(?,?,?,?,?)`, id, uid, kind, webAuthnJSON{session}, time.Now().Add(5*time.Minute).Unix())
	return err
}
func (s *Store) takeCeremony(ctx context.Context, id, uid, kind string) (webauthn.SessionData, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return webauthn.SessionData{}, err
	}
	defer tx.Rollback()
	var b []byte
	var expiry int64
	if err = tx.QueryRowContext(ctx, `SELECT data,expires_at FROM ceremonies WHERE id=? AND user_id=? AND kind=?`, id, uid, kind).Scan(&b, &expiry); err != nil {
		return webauthn.SessionData{}, err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM ceremonies WHERE id=?`, id); err != nil {
		return webauthn.SessionData{}, err
	}
	if err = tx.Commit(); err != nil {
		return webauthn.SessionData{}, err
	}
	if expiry < time.Now().Unix() {
		return webauthn.SessionData{}, errors.New("ceremony expired")
	}
	var session webauthn.SessionData
	err = json.Unmarshal(b, &session)
	return session, err
}
func (s *Store) remainingCodes(ctx context.Context, uid string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM recovery_codes WHERE user_id=?`, uid).Scan(&n)
	return n, err
}
func codeHash(code string) []byte { h := sha256.Sum256([]byte(code)); return h[:] }
