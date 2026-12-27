package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/gwillem/signal-go/internal/libsignal"
)

// GetIdentityKeyPair returns the local ACI identity key pair.
func (s *Store) GetIdentityKeyPair() (*libsignal.PrivateKey, error) {
	if len(s.identityKeyBytes) == 0 {
		return nil, fmt.Errorf("store: identity key pair not set")
	}
	return libsignal.DeserializePrivateKey(s.identityKeyBytes)
}

// GetLocalRegistrationID returns the local ACI registration ID.
func (s *Store) GetLocalRegistrationID() (uint32, error) {
	return s.registrationID, nil
}

// GetPNIIdentityKeyPair returns the local PNI identity key pair.
func (s *Store) GetPNIIdentityKeyPair() (*libsignal.PrivateKey, error) {
	s.pniMu.RLock()
	defer s.pniMu.RUnlock()
	if len(s.pniKeyBytes) == 0 {
		return nil, fmt.Errorf("store: PNI identity key pair not set")
	}
	return libsignal.DeserializePrivateKey(s.pniKeyBytes)
}

// GetPNIRegistrationID returns the local PNI registration ID.
func (s *Store) GetPNIRegistrationID() (uint32, error) {
	s.pniMu.RLock()
	defer s.pniMu.RUnlock()
	return s.pniRegID, nil
}

// SaveIdentityKey stores a remote identity key (serialized bytes) for the given address.
// Returns true if this replaced an existing different identity key.
func (s *Store) SaveIdentityKey(address *libsignal.Address, key []byte) (bool, error) {
	name, err := address.Name()
	if err != nil {
		return false, fmt.Errorf("store: identity address name: %w", err)
	}

	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	return s.saveIdentity(name, key)
}

const (
	Untrusted = iota
	Trusted
	Verified
)

// SetTrustPolicy configures new keys before use. The default is on-first-use.
func (s *Store) SetTrustPolicy(policy string) { s.trustPolicy = policy }

func (s *Store) saveIdentity(name string, key []byte) (bool, error) {
	var existing []byte
	err := s.db.QueryRow("SELECT public_key FROM identity WHERE address = ?", name).Scan(&existing)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err == nil && bytes.Equal(existing, key) {
		return false, nil
	}
	changed := err == nil
	level := Trusted
	if s.trustPolicy == "never" || (changed && s.trustPolicy != "always") {
		level = Untrusted
	}
	_, err = s.db.Exec("INSERT OR REPLACE INTO identity(address,public_key,trust,added) VALUES (?,?,?,?)", name, key, level, time.Now().UnixMilli())
	return changed, err
}

type Identity struct {
	Address string
	Key     []byte
	Trust   int
	Added   int64
}

func (s *Store) Identities(address string) ([]Identity, error) {
	rows, err := s.db.Query("SELECT address,public_key,trust,added FROM identity WHERE ?='' OR address=? ORDER BY address", address, address)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []Identity
	for rows.Next() {
		var id Identity
		if err := rows.Scan(&id.Address, &id.Key, &id.Trust, &id.Added); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Match the exact key that was checked so a simultaneous key change cannot
// cause verification of a replacement key.
func (s *Store) TrustIdentity(address string, key []byte, verified bool) error {
	level := Trusted
	if verified {
		level = Verified
	}
	r, err := s.db.Exec("UPDATE identity SET trust=max(trust,?) WHERE address=? AND public_key=?", level, address, key)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return errors.New("identity missing or changed during verification")
	}
	return nil
}

// GetIdentityKey loads a remote identity key for the given address.
// Returns nil, nil if no identity key exists for this address.
func (s *Store) GetIdentityKey(address *libsignal.Address) (*libsignal.PublicKey, error) {
	name, err := address.Name()
	if err != nil {
		return nil, fmt.Errorf("store: identity address name: %w", err)
	}

	var data []byte
	err = s.db.QueryRow(
		"SELECT public_key FROM identity WHERE address = ?", name,
	).Scan(&data)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: load identity key: %w", err)
	}

	return libsignal.DeserializePublicKey(data)
}

// IsTrustedIdentity checks whether a remote identity key is trusted.
// A changed incoming key cannot replace the saved key. When sending, save
// a changed key as untrusted for explicit verification, as in signal-cli.
func (s *Store) IsTrustedIdentity(address *libsignal.Address, key *libsignal.PublicKey, direction uint) (bool, error) {
	if s.trustPolicy == "always" {
		return true, nil
	}
	name, err := address.Name()
	if err != nil {
		return false, err
	}
	raw, err := key.Serialize()
	if err != nil {
		return false, err
	}
	s.identityMu.Lock()
	defer s.identityMu.Unlock()
	var existing []byte
	var level int
	err = s.db.QueryRow("SELECT public_key,trust FROM identity WHERE address=?", name).Scan(&existing, &level)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err == nil {
		if bytes.Equal(existing, raw) {
			return level == Trusted || level == Verified, nil
		}
		if direction != 0 {
			return false, nil
		}
	}
	changed, err := s.saveIdentity(name, raw)
	return err == nil && !changed && s.trustPolicy != "never", err
}

// ApplyIdentityTrust applies a linked device's decision only to the same
// public key. An absent or replaced key makes the sync obsolete.
func (s *Store) ApplyIdentityTrust(aci string, key []byte, level int) error {
	if level != Trusted && level != Verified && level != Untrusted {
		return errors.New("invalid trust level")
	}
	_, err := s.db.Exec("UPDATE identity SET trust=? WHERE address=? AND public_key=?", level, aci, key)
	return err
}
