package store

import (
	"database/sql"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	_ "modernc.org/sqlite"

	"github.com/gwillem/signal-go/internal/libsignal"
)

// Store wraps a SQLite database and implements all libsignal store interfaces
// plus account credential management.
type Store struct {
	pniMu            sync.RWMutex
	trustPolicy      string
	identityMu       sync.Mutex
	logger           *log.Logger
	db               *sql.DB
	identityKeyBytes []byte // cached serialized ACI identity key from account table
	registrationID   uint32 // cached ACI registration ID from account table
	pniKeyBytes      []byte // cached serialized PNI identity key from account table
	pniRegID         uint32 // cached PNI registration ID from account table
}

// Compile-time interface checks.
var (
	_ libsignal.SessionStore      = (*Store)(nil)
	_ libsignal.IdentityKeyStore  = (*Store)(nil)
	_ libsignal.IdentityKeyStore  = (*PNIIdentityStore)(nil)
	_ libsignal.PreKeyStore       = (*Store)(nil)
	_ libsignal.SignedPreKeyStore = (*Store)(nil)
	_ libsignal.KyberPreKeyStore  = (*Store)(nil)
	_ libsignal.SenderKeyStore    = (*Store)(nil)
)

const schema = `
CREATE TABLE IF NOT EXISTS send_log (
 recipient TEXT NOT NULL, device INTEGER NOT NULL, sent INTEGER NOT NULL,
 content BLOB NOT NULL, urgent INTEGER NOT NULL,
 PRIMARY KEY (recipient,device,sent)
);
CREATE INDEX IF NOT EXISTS send_log_expiry ON send_log(sent);
CREATE TABLE IF NOT EXISTS group_send_payload (
 distribution TEXT NOT NULL, sent INTEGER NOT NULL, content BLOB NOT NULL, urgent INTEGER NOT NULL,
 PRIMARY KEY (distribution,sent)
);
CREATE TABLE IF NOT EXISTS group_send_device (
 recipient TEXT NOT NULL, device INTEGER NOT NULL, sent INTEGER NOT NULL, distribution TEXT NOT NULL,
 PRIMARY KEY (recipient,device,sent,distribution)
);
CREATE INDEX IF NOT EXISTS group_send_expiry ON group_send_device(sent,distribution);
CREATE TRIGGER IF NOT EXISTS remove_delivered_group_payload AFTER DELETE ON group_send_device
 WHEN NOT EXISTS (SELECT 1 FROM group_send_device WHERE sent=OLD.sent AND distribution=OLD.distribution)
 BEGIN DELETE FROM group_send_payload WHERE sent=OLD.sent AND distribution=OLD.distribution; END;
CREATE TABLE IF NOT EXISTS sticker_pack (
 id BLOB PRIMARY KEY,
 pack_key BLOB NOT NULL,
 manifest BLOB,
 installed INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS account (
	key TEXT PRIMARY KEY,
	value BLOB
);
CREATE TABLE IF NOT EXISTS session (
	address TEXT NOT NULL,
	device_id INTEGER NOT NULL,
	record BLOB NOT NULL,
	PRIMARY KEY (address, device_id)
);
CREATE TABLE IF NOT EXISTS identity (
	address TEXT PRIMARY KEY,
	public_key BLOB NOT NULL
);
CREATE TRIGGER IF NOT EXISTS forget_sent_on_key_change BEFORE INSERT ON identity
 WHEN EXISTS (SELECT 1 FROM identity WHERE address=NEW.address AND public_key<>NEW.public_key)
 BEGIN DELETE FROM send_log WHERE recipient=NEW.address; END;
CREATE TRIGGER IF NOT EXISTS forget_group_sent_on_key_change BEFORE INSERT ON identity
 WHEN EXISTS (SELECT 1 FROM identity WHERE address=NEW.address AND public_key<>NEW.public_key)
 BEGIN DELETE FROM group_send_device WHERE recipient=NEW.address; END;
CREATE TABLE IF NOT EXISTS pre_key (
	id INTEGER PRIMARY KEY,
	record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS signed_pre_key (
	id INTEGER PRIMARY KEY,
	record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS kyber_pre_key (
	id INTEGER PRIMARY KEY,
	record BLOB NOT NULL,
	used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS contact (
	aci TEXT PRIMARY KEY,
	number TEXT NOT NULL DEFAULT '',
	name TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS recipient_device (
	aci TEXT NOT NULL,
	device_id INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	PRIMARY KEY (aci, device_id)
);
CREATE TABLE IF NOT EXISTS sender_key (
	sender_aci TEXT NOT NULL,
	sender_device INTEGER NOT NULL,
	distribution_id BLOB NOT NULL,
	record BLOB NOT NULL,
	PRIMARY KEY (sender_aci, sender_device, distribution_id)
);
CREATE TABLE IF NOT EXISTS groups (
	group_id TEXT PRIMARY KEY,
	master_key BLOB NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	revision INTEGER NOT NULL DEFAULT 0,
	updated_at INTEGER NOT NULL
);
`

// DefaultDataDir returns the default data directory for signal-go databases.
// Uses $XDG_DATA_HOME/signal-go, falling back to ~/.local/share/signal-go.
func DefaultDataDir() string {
	dataHome := os.Getenv("XDG_DATA_HOME")
	if dataHome == "" {
		home, _ := os.UserHomeDir()
		dataHome = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(dataHome, "signal-go")
}

// Open opens or creates a SQLite store at the given path.
// If dbPath is empty, it defaults to $XDG_DATA_HOME/signal-go/default.db.
func Open(dbPath string) (*Store, error) {
	if dbPath == "" {
		dbPath = filepath.Join(DefaultDataDir(), "default.db")
	}

	if err := os.MkdirAll(filepath.Dir(dbPath), 0700); err != nil {
		return nil, fmt.Errorf("store: create dir: %w", err)
	}

	abs, err := filepath.Abs(dbPath)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(abs, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: abs, RawQuery: "_pragma=busy_timeout(5000)"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, fmt.Errorf("store: open db: %w", err)
	}

	// Enable WAL mode for better concurrent read performance.
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: set WAL mode: %w", err)
	}

	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: create schema: %w", err)
	}

	// Run migrations for schema changes
	if err := runMigrations(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: run migrations: %w", err)
	}

	if err := pruneSendLog(db); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

// runMigrations applies any necessary schema changes.
func runMigrations(db *sql.DB) error {
	// Existing identities were accepted locally under trust-on-first-use.
	for _, column := range []string{"trust INTEGER NOT NULL DEFAULT 1", "added INTEGER NOT NULL DEFAULT 0"} {
		if _, err := db.Exec("ALTER TABLE identity ADD COLUMN " + column); err != nil && !isColumnExistsError(err) {
			return fmt.Errorf("identity migration: %w", err)
		}
	}
	for _, column := range []string{"family_name TEXT NOT NULL DEFAULT ''", "nick_given TEXT NOT NULL DEFAULT ''", "nick_family TEXT NOT NULL DEFAULT ''", "note TEXT NOT NULL DEFAULT ''", "hidden INTEGER NOT NULL DEFAULT 0", "expire_timer INTEGER NOT NULL DEFAULT 0", "expire_version INTEGER NOT NULL DEFAULT 0"} {
		if _, err := db.Exec("ALTER TABLE contact ADD COLUMN " + column); err != nil && !isColumnExistsError(err) {
			return fmt.Errorf("contact migration: %w", err)
		}
	}
	if _, err := db.Exec("ALTER TABLE contact ADD COLUMN avatar BLOB"); err != nil && !isColumnExistsError(err) {
		return fmt.Errorf("contact avatar migration: %w", err)
	}
	// Migration: Add profile_key column to contact table if it doesn't exist
	_, err := db.Exec("ALTER TABLE contact ADD COLUMN profile_key BLOB")
	if err != nil && !isColumnExistsError(err) {
		return fmt.Errorf("add profile_key column: %w", err)
	}

	// Migration: Add endorsement columns to groups table
	_, err = db.Exec("ALTER TABLE groups ADD COLUMN endorsements_response BLOB")
	if err != nil && !isColumnExistsError(err) {
		return fmt.Errorf("add endorsements_response column: %w", err)
	}
	_, err = db.Exec("ALTER TABLE groups ADD COLUMN endorsements_expiry INTEGER DEFAULT 0")
	if err != nil && !isColumnExistsError(err) {
		return fmt.Errorf("add endorsements_expiry column: %w", err)
	}

	// Migration: Add distribution_id column to groups table
	_, err = db.Exec("ALTER TABLE groups ADD COLUMN distribution_id TEXT DEFAULT ''")
	if err != nil && !isColumnExistsError(err) {
		return fmt.Errorf("add distribution_id column: %w", err)
	}

	// Migration: Create sender_key_shared table for SKDM distribution tracking
	_, err = db.Exec(`CREATE TABLE IF NOT EXISTS sender_key_shared (
		distribution_id BLOB NOT NULL,
		address TEXT NOT NULL,
		PRIMARY KEY (distribution_id, address)
	)`)
	if err != nil {
		return fmt.Errorf("create sender_key_shared table: %w", err)
	}

	// Migration: Add index on contact.number for reverse phone number lookups
	_, err = db.Exec("CREATE INDEX IF NOT EXISTS idx_contact_number ON contact(number)")
	if err != nil {
		return fmt.Errorf("create idx_contact_number: %w", err)
	}

	return nil
}

// isColumnExistsError checks if the error is due to column already existing.
func isColumnExistsError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "duplicate column") || strings.Contains(msg, "already exists")
}

// Close closes the database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// SetIdentity sets the local ACI identity key pair and registration ID.
// The key is serialized to bytes for storage; the caller retains ownership of keyPair.
func (s *Store) SetIdentity(keyPair *libsignal.PrivateKey, registrationID uint32) error {
	data, err := keyPair.Serialize()
	if err != nil {
		return fmt.Errorf("store: serialize ACI identity key: %w", err)
	}
	s.identityKeyBytes = data
	s.registrationID = registrationID
	return nil
}

// SetPNIIdentity sets the local PNI identity key pair and registration ID.
// The key is serialized to bytes for storage; the caller retains ownership of keyPair.
func (s *Store) SetPNIIdentity(keyPair *libsignal.PrivateKey, registrationID uint32) error {
	s.pniMu.Lock()
	defer s.pniMu.Unlock()
	data, err := keyPair.Serialize()
	if err != nil {
		return fmt.Errorf("store: serialize PNI identity key: %w", err)
	}
	s.pniKeyBytes = data
	s.pniRegID = registrationID
	return nil
}

func (s *Store) SetLogger(l *log.Logger)     { s.logger = l }
func (s *Store) CallbackLogger() *log.Logger { return s.logger }
