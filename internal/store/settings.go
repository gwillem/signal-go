package store

import (
	"database/sql"
	"encoding/json"
	"errors"
)

// Configuration stores only fields supplied by sync or an explicit update.
// Nil values mean the primary has not provided the setting.
type Configuration struct {
	ReadReceipts                   *bool `json:"readReceipts,omitempty"`
	UnidentifiedDeliveryIndicators *bool `json:"unidentifiedDeliveryIndicators,omitempty"`
	TypingIndicators               *bool `json:"typingIndicators,omitempty"`
	LinkPreviews                   *bool `json:"linkPreviews,omitempty"`
}

func (s *Store) UpdateConfiguration(cfg Configuration) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO account(key,value) VALUES ('configuration',?)
 ON CONFLICT(key) DO UPDATE SET value=json_patch(account.value,excluded.value)`, string(data))
	return err
}
func (s *Store) Configuration() (Configuration, error) {
	var cfg Configuration
	var data []byte
	err := s.db.QueryRow("SELECT value FROM account WHERE key='configuration'").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

// BlockList maps ACIs, E.164 numbers and hex group IDs to block timestamps.
// A sync may mention a contact or group that is not yet stored locally.
type BlockList map[string]uint64

func (s *Store) BlockList() (BlockList, error) {
	list := BlockList{}
	var data []byte
	err := s.db.QueryRow("SELECT value FROM account WHERE key='blocked'").Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return list, nil
	}
	if err != nil {
		return nil, err
	}
	err = json.Unmarshal(data, &list)
	return list, err
}
func (s *Store) SaveBlockList(list BlockList) error {
	data, err := json.Marshal(list)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT OR REPLACE INTO account(key,value) VALUES('blocked',?)", data)
	return err
}

func (list BlockList) Contains(addresses ...string) bool {
	for _, id := range addresses {
		if _, ok := list[id]; ok && id != "" {
			return true
		}
	}
	return false
}
