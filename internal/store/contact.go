package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// Contact represents a Signal contact with ACI-to-phone-number mapping.
type Contact struct {
	Avatar     []byte
	ACI        string
	Number     string
	Name       string
	ProfileKey []byte // 32-byte profile key for unidentified access
}

// SaveContact upserts a single contact.
func (s *Store) SaveContact(c *Contact) error {
	_, err := s.db.Exec(
		"INSERT INTO contact (aci,number,name,profile_key,avatar) VALUES (?,?,?,?,?) ON CONFLICT(aci) DO UPDATE SET number=excluded.number,name=excluded.name,profile_key=coalesce(excluded.profile_key,contact.profile_key),avatar=coalesce(excluded.avatar,contact.avatar)",
		c.ACI, c.Number, c.Name, c.ProfileKey, c.Avatar,
	)
	if err != nil {
		return fmt.Errorf("store: save contact: %w", err)
	}
	return nil
}

// GetContactByACI returns the contact for the given ACI UUID, or nil if not found.
func (s *Store) GetContactByACI(aci string) (*Contact, error) {
	var c Contact
	err := s.db.QueryRow(
		"SELECT aci, number, name, profile_key FROM contact WHERE aci = ?", aci,
	).Scan(&c.ACI, &c.Number, &c.Name, &c.ProfileKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: get contact: %w", err)
	}
	return &c, nil
}

// GetContactByNumber returns the contact with the given E.164 phone number.
// Returns nil, nil if not found.
func (s *Store) GetContactByNumber(number string) (*Contact, error) {
	var c Contact
	err := s.db.QueryRow(
		"SELECT aci, number, name, profile_key FROM contact WHERE number = ?", number,
	).Scan(&c.ACI, &c.Number, &c.Name, &c.ProfileKey)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("store: get contact by number: %w", err)
	}
	return &c, nil
}

// LookupACI returns the ACI for the given E.164 phone number, or empty string if not found.
func (s *Store) LookupACI(number string) string {
	c, err := s.GetContactByNumber(number)
	if err != nil || c == nil {
		return ""
	}
	return c.ACI
}

// SaveContacts upserts multiple contacts in a single transaction.
func (s *Store) SaveContacts(contacts []*Contact) error {
	if len(contacts) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("store: begin tx: %w", err)
	}
	defer tx.Rollback()

	stmt, err := tx.Prepare("INSERT INTO contact (aci,number,name,profile_key,avatar) VALUES (?,?,?,?,?) ON CONFLICT(aci) DO UPDATE SET number=excluded.number,name=excluded.name,profile_key=coalesce(excluded.profile_key,contact.profile_key),avatar=coalesce(excluded.avatar,contact.avatar)")
	if err != nil {
		return fmt.Errorf("store: prepare: %w", err)
	}
	defer stmt.Close()

	for _, c := range contacts {
		if _, err := stmt.Exec(c.ACI, c.Number, c.Name, c.ProfileKey, c.Avatar); err != nil {
			return fmt.Errorf("store: save contact %q: %w", c.ACI, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

func (s *Store) ListContacts() ([]Contact, error) {
	rows, err := s.db.Query("SELECT aci,number,name FROM contact ORDER BY aci")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Contact
	for rows.Next() {
		var c Contact
		if err := rows.Scan(&c.ACI, &c.Number, &c.Name); err != nil {
			return nil, err
		}
		result = append(result, c)
	}
	return result, rows.Err()
}

func (s *Store) SetContactName(id, name string) error {
	_, err := s.db.Exec("INSERT INTO contact (aci,name) VALUES (?,?) ON CONFLICT(aci) DO UPDATE SET name=excluded.name", id, name)
	return err
}

func (s *Store) SetContactNumber(id, number string) error {
	_, err := s.db.Exec("INSERT INTO contact (aci,number) VALUES (?,?) ON CONFLICT(aci) DO UPDATE SET number=excluded.number", id, number)
	return err
}

func (s *Store) RemoveContact(id string) error {
	if id == "" {
		return fmt.Errorf("empty contact")
	}
	_, err := s.db.Exec("DELETE FROM contact WHERE aci=? OR number=?", id, id)
	return err
}

// SetContactProfileKey updates a group member's key without replacing address book data.
func (s *Store) SetContactProfileKey(id string, key []byte) error {
	_, err := s.db.Exec("INSERT INTO contact(aci,profile_key) VALUES (?,?) ON CONFLICT(aci) DO UPDATE SET profile_key=excluded.profile_key", id, key)
	return err
}

func (s *Store) ContactAvatar(id string) ([]byte, error) {
	var data []byte
	err := s.db.QueryRow("SELECT avatar FROM contact WHERE aci=?", id).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) || err == nil && len(data) == 0 {
		return nil, errors.New("no contact avatar")
	}
	return data, err
}
