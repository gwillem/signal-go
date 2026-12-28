package store

import (
	"database/sql"
	"errors"
	"fmt"

	"github.com/gwillem/signal-go/internal/libsignal"
)

// LoadSession loads a session record for the given address.
// Returns nil, nil if no session exists.
func (s *Store) LoadSession(address *libsignal.Address) (*libsignal.SessionRecord, error) {
	name, err := address.Name()
	if err != nil {
		return nil, fmt.Errorf("store: session address name: %w", err)
	}
	devID, err := address.DeviceID()
	if err != nil {
		return nil, fmt.Errorf("store: session address device id: %w", err)
	}

	var record []byte
	err = s.db.QueryRow(
		"SELECT record FROM session WHERE address = ? AND device_id = ?",
		name, devID,
	).Scan(&record)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: load session: %w", err)
	}

	return libsignal.DeserializeSessionRecord(record)
}

// StoreSession stores a session record (serialized bytes) for the given address.
func (s *Store) StoreSession(address *libsignal.Address, record []byte) error {
	name, err := address.Name()
	if err != nil {
		return fmt.Errorf("store: session address name: %w", err)
	}
	devID, err := address.DeviceID()
	if err != nil {
		return fmt.Errorf("store: session address device id: %w", err)
	}

	_, err = s.db.Exec(
		"INSERT OR REPLACE INTO session (address, device_id, record) VALUES (?, ?, ?)",
		name, devID, record,
	)
	if err != nil {
		return fmt.Errorf("store: store session: %w", err)
	}
	return nil
}

// ArchiveSession forces the next send to establish a new session. The old
// state is kept, because the peer may have sent messages that still need it.
// Also clears SKDM distribution tracking for this address so the sender key
// will be re-distributed on next group send.
func (s *Store) ArchiveSession(address string, deviceID uint32) error {
	for {
		data, err := s.sessionData(address, deviceID)
		if err != nil {
			return err
		}
		if done, err := s.replaceWithArchived(address, deviceID, data); done || err != nil {
			return err
		}
	}
}

// EndSessions archives the recipient's device sessions and removes the
// sender-key sharing records. The next send establishes fresh sessions.
func (s *Store) EndSessions(address string) error {
	rows, err := s.db.Query("SELECT device_id FROM session WHERE address=?", address)
	if err != nil {
		return err
	}
	defer rows.Close() //nolint:errcheck
	var devices []uint32
	for rows.Next() {
		var id uint32
		if err := rows.Scan(&id); err != nil {
			return err
		}
		devices = append(devices, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range devices {
		if err := s.ArchiveSession(address, id); err != nil {
			return err
		}
	}
	_, err = s.db.Exec("DELETE FROM sender_key_shared WHERE instr(address, ? || '.')=1", address)
	return err
}

// ArchiveMatchingSession archives only the session identified by a retry
// receipt. A concurrent send that replaced the session keeps its new one.
func (s *Store) ArchiveMatchingSession(address string, device uint32, key *libsignal.PublicKey) (bool, error) {
	data, err := s.sessionData(address, device)
	if data == nil || err != nil {
		return false, err
	}
	record, err := libsignal.DeserializeSessionRecord(data)
	if err != nil {
		return false, err
	}
	defer record.Destroy()
	if match, err := record.CurrentRatchetKeyMatches(key); err != nil || !match {
		return false, err
	}
	return s.replaceWithArchived(address, device, data)
}

// sessionData returns the serialized session record, or nil without a session.
func (s *Store) sessionData(address string, device uint32) ([]byte, error) {
	var data []byte
	err := s.db.QueryRow("SELECT record FROM session WHERE address=? AND device_id=?", address, device).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("store: load session: %w", err)
	}
	return data, nil
}

// replaceWithArchived archives the current state in the given record, stores
// it and clears the sender-key sharing of the device, all or nothing. It
// returns false if the stored record is no longer the given one.
func (s *Store) replaceWithArchived(address string, device uint32, data []byte) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, fmt.Errorf("store: archive session: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck
	if data != nil {
		var result sql.Result
		if archived, err := archivedRecord(data); err == nil {
			result, err = tx.Exec("UPDATE session SET record=? WHERE address=? AND device_id=? AND record=?", archived, address, device, data)
			if err != nil {
				return false, fmt.Errorf("store: archive session: %w", err)
			}
		} else {
			// An unreadable record cannot decrypt anything either.
			result, err = tx.Exec("DELETE FROM session WHERE address=? AND device_id=? AND record=?", address, device, data)
			if err != nil {
				return false, fmt.Errorf("store: delete unreadable session: %w", err)
			}
		}
		if n, err := result.RowsAffected(); n == 0 || err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec("DELETE FROM sender_key_shared WHERE address=?", fmt.Sprintf("%s.%d", address, device)); err != nil {
		return false, fmt.Errorf("store: clear sender key shared: %w", err)
	}
	return true, tx.Commit()
}

// archivedRecord moves the current state of a session record to its archive.
func archivedRecord(data []byte) ([]byte, error) {
	record, err := libsignal.DeserializeSessionRecord(data)
	if err != nil {
		return nil, err
	}
	defer record.Destroy()
	if err := record.ArchiveCurrentState(); err != nil {
		return nil, err
	}
	return record.Serialize()
}
