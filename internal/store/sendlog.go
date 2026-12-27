package store

import (
	"database/sql"
	"errors"
	"time"
)

// Only undelivered messages are eligible for resend. Like signal-cli,
// use the original send timestamp as the basis for the one-day retention limit.
func sendLogCutoff() int64 { return time.Now().Add(-24 * time.Hour).UnixMilli() }

func (s *Store) RememberSent(recipient string, devices []int, ts uint64, content []byte, urgent bool) error {
	if int64(ts) < sendLogCutoff() || len(devices) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = pruneSendLog(tx); err != nil {
		return err
	}
	for _, device := range devices {
		if _, err = tx.Exec("INSERT OR REPLACE INTO send_log(recipient,device,sent,content,urgent) VALUES (?,?,?,?,?)", recipient, device, ts, content, urgent); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SentContent(recipient string, device uint32, ts uint64) ([]byte, bool, error) {
	var data []byte
	var urgent bool
	if int64(ts) < sendLogCutoff() {
		return nil, false, nil
	}
	err := s.db.QueryRow("SELECT content,urgent FROM send_log WHERE recipient=? AND device=? AND sent=?", recipient, device, ts).Scan(&data, &urgent)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	return data, urgent, err
}

func (s *Store) Delivered(recipient string, device uint32, timestamps []uint64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, ts := range timestamps {
		if _, err = tx.Exec("DELETE FROM send_log WHERE recipient=? AND device=? AND sent=?", recipient, device, ts); err != nil {
			return err
		}
		if _, err = tx.Exec("DELETE FROM group_send_device WHERE recipient=? AND device=? AND sent=?", recipient, device, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func pruneSendLog(db interface {
	Exec(string, ...any) (sql.Result, error)
}) error {
	cutoff := sendLogCutoff()
	if _, err := db.Exec("DELETE FROM send_log WHERE sent<?", cutoff); err != nil {
		return err
	}
	_, err := db.Exec("DELETE FROM group_send_device WHERE sent<?", cutoff)
	return err
}

// GroupSend stores one payload per distribution and timestamp. Only devices
// included in the successful send can retrieve it for a retry.
type GroupSend struct {
	Distribution string
	Content      []byte
	Urgent       bool
}

func (s *Store) RememberGroupSent(devices map[string][]int, ts uint64, msg GroupSend) error {
	if int64(ts) < sendLogCutoff() || len(devices) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := pruneSendLog(tx); err != nil {
		return err
	}
	stmt, err := tx.Prepare("INSERT INTO group_send_device(recipient,device,sent,distribution) VALUES(?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	inserted := false
	for recipient, ids := range devices {
		for _, device := range ids {
			if _, err = stmt.Exec(recipient, device, ts, msg.Distribution); err != nil {
				return err
			}
			inserted = true
		}
	}
	if !inserted {
		return nil
	}
	// Conflicting timestamps cannot safely share a payload.
	if _, err = tx.Exec("INSERT INTO group_send_payload(distribution,sent,content,urgent) VALUES(?,?,?,?)", msg.Distribution, ts, msg.Content, msg.Urgent); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) GroupSends(recipient string, device uint32, ts uint64) ([]GroupSend, error) {
	if int64(ts) < sendLogCutoff() {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT distribution,content,urgent FROM group_send_device
	JOIN group_send_payload USING(distribution,sent) WHERE recipient=? AND device=? AND sent=?`, recipient, device, ts)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []GroupSend
	for rows.Next() {
		var m GroupSend
		if err := rows.Scan(&m.Distribution, &m.Content, &m.Urgent); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}
