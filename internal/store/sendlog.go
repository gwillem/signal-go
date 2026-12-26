package store

import (
	"database/sql"
	"errors"
	"time"
)

// Only undelivered direct messages are eligible for resend. Like signal-cli,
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
	if _, err = tx.Exec("DELETE FROM send_log WHERE sent<?", sendLogCutoff()); err != nil {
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
	}
	return tx.Commit()
}
