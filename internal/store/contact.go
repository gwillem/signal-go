package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// Contact represents a Signal contact with ACI-to-phone-number mapping.
type Contact struct {
	Given, Family, NickGiven, NickFamily, Note string
	HasProfileKey                              bool
	Hidden                                     bool
	Expiration, ExpireVersion                  uint32
	Avatar                                     []byte
	ACI                                        string
	Number                                     string
	Name                                       string
	ProfileKey                                 []byte // 32-byte profile key for unidentified access
}

// SaveContact upserts a single contact.
func (s *Store) SaveContact(c *Contact) error {
	_, err := s.db.Exec(
		"INSERT INTO contact (aci,number,name,profile_key,avatar) VALUES (?,?,?,?,?) ON CONFLICT(aci) DO UPDATE SET number=excluded.number,family_name=CASE WHEN name=excluded.name THEN family_name ELSE '' END,name=excluded.name,profile_key=coalesce(excluded.profile_key,contact.profile_key),avatar=coalesce(excluded.avatar,contact.avatar)",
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

	stmt, err := tx.Prepare("INSERT INTO contact (aci,number,name,profile_key,avatar) VALUES (?,?,?,?,?) ON CONFLICT(aci) DO UPDATE SET number=excluded.number,family_name=CASE WHEN name=excluded.name THEN family_name ELSE '' END,name=excluded.name,profile_key=coalesce(excluded.profile_key,contact.profile_key),avatar=coalesce(excluded.avatar,contact.avatar)")
	if err != nil {
		return fmt.Errorf("store: prepare: %w", err)
	}
	defer stmt.Close()

	for _, c := range contacts {
		if _, err := stmt.Exec(c.ACI, c.Number, c.Name, c.ProfileKey, c.Avatar); err != nil {
			return fmt.Errorf("store: save contact %q: %w", c.ACI, err)
		}
		if c.ExpireVersion != 0 {
			if _, err := tx.Exec("UPDATE contact SET expire_timer=?,expire_version=? WHERE aci=? AND expire_version<=?", c.Expiration, c.ExpireVersion, c.ACI, c.ExpireVersion); err != nil {
				return err
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

func (s *Store) ListContacts() ([]Contact, error) {
	return s.listContacts(false)
}

func (s *Store) SyncContacts() ([]Contact, error) { return s.listContacts(true) }

func (s *Store) listContacts(sync bool) ([]Contact, error) {
	selectAvatar := "NULL FROM contact"
	if sync {
		selectAvatar = "avatar FROM contact WHERE hidden=0 AND (name<>'' OR number<>'')"
	}
	rows, err := s.db.Query("SELECT aci,number,name,family_name,nick_given,nick_family,note,hidden,expire_timer,expire_version,length(coalesce(profile_key,''))=32," + selectAvatar + " ORDER BY aci")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []Contact
	for rows.Next() {
		var c Contact
		if err := rows.Scan(&c.ACI, &c.Number, &c.Name, &c.Family, &c.NickGiven, &c.NickFamily, &c.Note, &c.Hidden, &c.Expiration, &c.ExpireVersion, &c.HasProfileKey, &c.Avatar); err != nil {
			return nil, err
		}
		c.Given = strings.TrimSpace(strings.TrimSuffix(c.Name, c.Family))
		result = append(result, c)
	}
	return result, rows.Err()
}

func (s *Store) SetContactName(id, name string) error {
	_, err := s.db.Exec("INSERT INTO contact (aci,name) VALUES (?,?) ON CONFLICT(aci) DO UPDATE SET name=excluded.name,family_name=''", id, name)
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

// ContactPatch distinguishes clearing a field from leaving it unchanged.
type ContactPatch struct {
	Given, Family, NickGiven, NickFamily, Note *string
}

func (s *Store) PatchContact(id string, p ContactPatch) error {
	_, err := s.db.Exec(`INSERT INTO contact(aci,name,family_name,nick_given,nick_family,note)
 VALUES(?1,trim(coalesce(?2,'')||' '||coalesce(?3,'')),coalesce(?3,''),coalesce(?4,''),coalesce(?5,''),coalesce(?6,''))
 ON CONFLICT(aci) DO UPDATE SET
 name=trim(coalesce(?2,rtrim(substr(name,1,length(name)-length(family_name))))||' '||coalesce(?3,family_name)),
 family_name=coalesce(?3,family_name),nick_given=coalesce(?4,nick_given),
 nick_family=coalesce(?5,nick_family),note=coalesce(?6,note),hidden=0`, id, p.Given, p.Family, p.NickGiven, p.NickFamily, p.Note)
	return err
}

func (s *Store) ContactTimer(id string) (seconds, version uint32, err error) {
	err = s.db.QueryRow("SELECT expire_timer,expire_version FROM contact WHERE aci=?", id).Scan(&seconds, &version)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return
}

func (s *Store) SaveContactTimer(id string, seconds, version uint32) error {
	if id == "" || version == 0 {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO contact(aci,expire_timer,expire_version) VALUES(?,?,?)
 ON CONFLICT(aci) DO UPDATE SET expire_timer=excluded.expire_timer,expire_version=excluded.expire_version
 WHERE excluded.expire_version>=contact.expire_version`, id, seconds, version)
	return err
}

func (s *Store) HideContact(id string) error {
	if id == "" {
		return errors.New("empty contact")
	}
	_, err := s.db.Exec("UPDATE contact SET hidden=1 WHERE aci=? OR number=?", id, id)
	return err
}

// ForgetContact also discards stored trust decisions and device sessions.
// A block is a separate user decision and must survive forgetting a contact.
func (s *Store) ForgetContact(id string) error {
	if id == "" {
		return errors.New("empty contact")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var aci string
	err = tx.QueryRow("SELECT aci FROM contact WHERE aci=? OR number=?", id, id).Scan(&aci)
	if errors.Is(err, sql.ErrNoRows) {
		aci = id
	} else if err != nil {
		return err
	}
	for _, stmt := range []string{"DELETE FROM send_log WHERE recipient=?", "DELETE FROM group_send_device WHERE recipient=?", "DELETE FROM session WHERE address=?", "DELETE FROM identity WHERE address=?", "DELETE FROM recipient_device WHERE aci=?", "DELETE FROM sender_key WHERE sender_aci=?", "DELETE FROM sender_key_shared WHERE instr(address, ? || '.')=1", "DELETE FROM contact WHERE aci=?"} {
		if _, err = tx.Exec(stmt, aci); err != nil {
			return err
		}
	}
	return tx.Commit()
}
