package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

const pendingNumberKey = "pendingNumberChange"

// PendingNumberChange keeps the session and primary's new keys durable until
// the account service confirms which phone number is active.
type PendingNumberChange struct {
	Number, Session string
	DeviceData      []byte
}

func (s *Store) PendingNumberChange() (*PendingNumberChange, error) {
	var raw []byte
	err := s.db.QueryRow("SELECT value FROM account WHERE key=?", pendingNumberKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var change PendingNumberChange
	if err = json.Unmarshal(raw, &change); err != nil {
		return nil, err
	}
	return &change, nil
}

func (s *Store) StageNumberChange(change PendingNumberChange) error {
	if change.Number == "" || change.Session == "" {
		return errors.New("invalid number change session")
	}
	raw, err := json.Marshal(change)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT OR REPLACE INTO account(key,value) VALUES (?,?)", pendingNumberKey, raw)
	return err
}

// CommitNumberChange updates the phone identity and both pre-key records in
// one transaction. Other account settings may have changed during the request.
func (s *Store) CommitNumberChange(aci, pni, number string, reg int, priv, pub []byte, spkID uint32, spk []byte, kpkID uint32, kpk []byte) error {
	if aci == "" || pni == "" || number == "" || reg <= 0 || len(priv) != 32 || len(pub) != 33 || len(spk) == 0 || len(kpk) == 0 {
		return errors.New("invalid phone identity")
	}
	s.pniMu.Lock()
	defer s.pniMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw []byte
	if err = tx.QueryRow("SELECT value FROM account WHERE key=?", accountKey).Scan(&raw); err != nil {
		return err
	}
	var acct Account
	if err = json.Unmarshal(raw, &acct); err != nil {
		return err
	}
	if acct.ACI != aci {
		return fmt.Errorf("account changed during number update")
	}
	acct.PNI = pni
	acct.Number = number
	acct.PNIRegistrationID = reg
	acct.PNIIdentityKeyPrivate = priv
	acct.PNIIdentityKeyPublic = pub
	acct.PNISignedPreKeyID = spkID
	acct.PNIKyberPreKeyID = kpkID
	raw, err = json.Marshal(acct)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO signed_pre_key(id,record) VALUES(?,?)", spkID, spk); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO kyber_pre_key(id,record) VALUES(?,?)", kpkID, kpk); err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE account SET value=? WHERE key=?", raw, accountKey); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM account WHERE key=?", pendingNumberKey); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.pniKeyBytes = priv
	s.pniRegID = uint32(reg)
	return nil
}
