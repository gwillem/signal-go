package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
)

// Account holds all post-link credentials needed to authenticate and operate.
type Account struct {
	Username           string `json:"username,omitempty"`
	UsernameLink       string `json:"usernameLink,omitempty"`
	ACISignedPreKeyID  uint32 `json:"aciSignedPreKeyId,omitempty"`
	ACIKyberPreKeyID   uint32 `json:"aciKyberPreKeyId,omitempty"`
	PNISignedPreKeyID  uint32 `json:"pniSignedPreKeyId,omitempty"`
	PNIKyberPreKeyID   uint32 `json:"pniKyberPreKeyId,omitempty"`
	AccountEntropyPool string `json:"accountEntropyPool,omitempty"`
	MediaRootBackupKey []byte `json:"mediaRootBackupKey,omitempty"`
	Unregistered       bool   `json:"unregistered,omitempty"`
	Number             string `json:"number"`
	ACI                string `json:"aci"`
	PNI                string `json:"pni"`
	Password           string `json:"password"`
	DeviceID           int    `json:"deviceId"`
	RegistrationID     int    `json:"registrationId"`
	PNIRegistrationID  int    `json:"pniRegistrationId"`

	ACIIdentityKeyPrivate []byte `json:"aciIdentityKeyPrivate"`
	ACIIdentityKeyPublic  []byte `json:"aciIdentityKeyPublic"`
	PNIIdentityKeyPrivate []byte `json:"pniIdentityKeyPrivate"`
	PNIIdentityKeyPublic  []byte `json:"pniIdentityKeyPublic"`
	ProfileKey            []byte `json:"profileKey"`
	MasterKey             []byte `json:"masterKey"`
}

const accountKey = "account"

// SaveAccount persists the account credentials to the database.
func (s *Store) SaveAccount(acct *Account) error {
	data, err := json.Marshal(acct)
	if err != nil {
		return fmt.Errorf("store: marshal account: %w", err)
	}
	_, err = s.db.Exec(
		"INSERT OR REPLACE INTO account (key, value) VALUES (?, ?)",
		accountKey, data,
	)
	if err != nil {
		return fmt.Errorf("store: save account: %w", err)
	}
	return nil
}

// LoadAccount loads the account credentials from the database.
// Returns nil, nil if no account has been saved.
func (s *Store) LoadAccount() (*Account, error) {
	var data []byte
	err := s.db.QueryRow(
		"SELECT value FROM account WHERE key = ?", accountKey,
	).Scan(&data)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: load account: %w", err)
	}

	var acct Account
	if err := json.Unmarshal(data, &acct); err != nil {
		return nil, fmt.Errorf("store: unmarshal account: %w", err)
	}
	return &acct, nil
}

// AccountIdentifiers only reads the two public selectors, without schema changes.
func AccountIdentifiers(path string) (string, string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", "", err
	}
	uri := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return "", "", err
	}
	defer db.Close()
	var number, aci string
	err = db.QueryRow("SELECT coalesce(json_extract(CAST(value AS TEXT),'$.number'),''), json_extract(CAST(value AS TEXT),'$.aci') FROM account WHERE key=?", accountKey).Scan(&number, &aci)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return number, aci, err
}

// SetSyncKeys updates linked-device keys atomically without overwriting
// concurrent changes to the rest of the account.
func (s *Store) SetSyncKeys(master []byte, pool string, media []byte) error {
	if len(master) != 32 || len(media) != 0 && len(media) != 32 {
		return fmt.Errorf("invalid storage sync key length")
	}
	patch := map[string]any{"masterKey": master, "accountEntropyPool": pool}
	if len(media) > 0 {
		patch["mediaRootBackupKey"] = media
	}
	data, err := json.Marshal(patch)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("UPDATE account SET value=json_patch(CAST(value AS TEXT),?) WHERE key=?", string(data), accountKey)
	return err
}

func (s *Store) SetUsername(name, link string) error {
	_, err := s.db.Exec("UPDATE account SET value=json_set(CAST(value AS TEXT),'$.username',?,'$.usernameLink',?) WHERE key=?", name, link, accountKey)
	return err
}
