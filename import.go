package signal

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/store"
)

// javaIdentity holds the ACI or PNI section of a signal-cli account file.
type javaIdentity struct {
	ServiceID          string `json:"serviceId"`
	RegistrationID     int    `json:"registrationId"`
	SignedPreKeyID     uint32 `json:"activeSignedPreKeyId"`
	KyberPreKeyID      uint32 `json:"activeLastResortKyberPreKeyId"`
	IdentityPrivateKey []byte `json:"identityPrivateKey"`
	IdentityPublicKey  []byte `json:"identityPublicKey"`
}

type javaAccountFile struct {
	Registered         bool         `json:"registered"`
	Environment        string       `json:"serviceEnvironment"` // LIVE or STAGING, LIVE if absent
	Number             string       `json:"number"`
	DeviceID           int          `json:"deviceId"`
	Password           string       `json:"password"`
	ProfileKey         []byte       `json:"profileKey"`
	PINMasterKey       []byte       `json:"pinMasterKey"`
	AccountEntropyPool string       `json:"accountEntropyPool"`
	MediaRootBackupKey []byte       `json:"mediaRootBackupKey"`
	ACI                javaIdentity `json:"aciAccountData"`
	PNI                javaIdentity `json:"pniAccountData"`
}

// javaPreKeys maps key IDs to serialized records. signal-cli numbers ACI and
// PNI keys separately, while the Go store has one ID space.
type javaPreKeys struct{ ec, signed, kyber map[uint32][]byte }

// ImportSignalCLI takes over a registered account from the Java signal-cli.
// The file is the numbered account file in its data directory. The matching
// account.db must be in the .d directory next to it. The account keeps its
// device ID, identity keys and profile, so no registration takes place.
//
// Sessions, contacts and groups are not imported. Neither are the block list
// and trust decisions: blocked people can write again, and changed identity
// keys are trusted on first use. Stop signal-cli first and
// never use it for this account again: two programs sharing one device corrupt
// each other's sessions. The returned client is loaded.
func ImportSignalCLI(file string, opts ...Option) (*Client, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	var j javaAccountFile
	if err := json.Unmarshal(raw, &j); err != nil {
		return nil, fmt.Errorf("import: parse account file: %w", err)
	}
	acct, err := j.account()
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	c := NewClient(opts...)
	if (j.Environment == "STAGING") != c.staging {
		return nil, errors.New("import: the account and the client use different Signal environments, see WithStaging")
	}
	keys, err := readJavaPreKeys(filepath.Join(file+".d", "account.db"))
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	for _, id := range []uint32{acct.ACISignedPreKeyID, acct.PNISignedPreKeyID} {
		if keys.signed[id] == nil {
			return nil, fmt.Errorf("import: active signed pre-key %d is missing", id)
		}
	}
	for _, id := range []uint32{acct.ACIKyberPreKeyID, acct.PNIKyberPreKeyID} {
		if keys.kyber[id] == nil {
			return nil, fmt.Errorf("import: active Kyber pre-key %d is missing", id)
		}
	}

	existing, err := ListAccounts(c.dataDir)
	if err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	for _, info := range existing {
		if info.ACI == acct.ACI || info.Number == acct.Number {
			return nil, fmt.Errorf("import: account %s already exists", acct.Number)
		}
	}
	c.aci = acct.ACI
	if err := c.openStore(); err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	if err := saveImport(c.store, acct, keys); err != nil {
		c.Close() //nolint:errcheck
		return nil, fmt.Errorf("import: %w", err)
	}
	if err := c.store.Close(); err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	c.store = nil
	if err := c.Load(); err != nil {
		return nil, fmt.Errorf("import: %w", err)
	}
	return c, nil
}

// saveImport writes the account last, so that an interrupted import leaves no
// account behind and can be repeated.
func saveImport(s *store.Store, acct *store.Account, keys *javaPreKeys) error {
	previous, err := s.LoadAccount()
	if err != nil {
		return err
	}
	if previous != nil {
		return errors.New("database already contains an account")
	}
	for id, record := range keys.ec {
		if err := s.StorePreKey(id, record); err != nil {
			return err
		}
	}
	for id, record := range keys.signed {
		if err := s.StoreSignedPreKey(id, record); err != nil {
			return err
		}
	}
	for id, record := range keys.kyber {
		if err := s.StoreKyberPreKey(id, record); err != nil {
			return err
		}
	}
	return s.SaveAccount(acct)
}

func (j *javaAccountFile) account() (*store.Account, error) {
	if !j.Registered {
		return nil, errors.New("account is not registered")
	}
	if j.Number == "" || j.Password == "" || j.DeviceID < 1 || len(j.ProfileKey) != 32 {
		return nil, errors.New("account file is incomplete")
	}
	aci, err := uuid.Parse(j.ACI.ServiceID)
	if err != nil {
		return nil, fmt.Errorf("invalid ACI: %w", err)
	}
	pni, err := uuid.Parse(strings.TrimPrefix(j.PNI.ServiceID, "PNI:"))
	if err != nil {
		return nil, fmt.Errorf("invalid PNI: %w", err)
	}
	for _, id := range []javaIdentity{j.ACI, j.PNI} {
		if err := checkKeyPair(id.IdentityPrivateKey, id.IdentityPublicKey); err != nil {
			return nil, fmt.Errorf("identity of %s: %w", id.ServiceID, err)
		}
	}
	acct := &store.Account{
		Number:                j.Number,
		ACI:                   aci.String(),
		PNI:                   pni.String(),
		Password:              j.Password,
		DeviceID:              j.DeviceID,
		RegistrationID:        j.ACI.RegistrationID,
		PNIRegistrationID:     j.PNI.RegistrationID,
		ACIIdentityKeyPrivate: j.ACI.IdentityPrivateKey,
		ACIIdentityKeyPublic:  j.ACI.IdentityPublicKey,
		PNIIdentityKeyPrivate: j.PNI.IdentityPrivateKey,
		PNIIdentityKeyPublic:  j.PNI.IdentityPublicKey,
		ACISignedPreKeyID:     j.ACI.SignedPreKeyID,
		ACIKyberPreKeyID:      j.ACI.KyberPreKeyID,
		PNISignedPreKeyID:     j.PNI.SignedPreKeyID,
		PNIKyberPreKeyID:      j.PNI.KyberPreKeyID,
		ProfileKey:            j.ProfileKey,
		AccountEntropyPool:    j.AccountEntropyPool,
		MediaRootBackupKey:    j.MediaRootBackupKey,
	}
	// Same order as SignalAccount.getMasterKey in signal-cli.
	switch {
	case len(j.PINMasterKey) == 32:
		acct.MasterKey = j.PINMasterKey
	case j.AccountEntropyPool != "":
		if acct.MasterKey, err = libsignal.StorageMasterKey(j.AccountEntropyPool); err != nil {
			return nil, fmt.Errorf("master key: %w", err)
		}
	case j.DeviceID == 1:
		return nil, errors.New("primary account has no master key")
	}
	return acct, nil
}

func checkKeyPair(private, public []byte) error {
	priv, err := libsignal.DeserializePrivateKey(private)
	if err != nil {
		return err
	}
	defer priv.Destroy()
	pub, err := priv.PublicKey()
	if err != nil {
		return err
	}
	defer pub.Destroy()
	data, err := pub.Serialize()
	if err != nil {
		return err
	}
	if !bytes.Equal(data, public) {
		return errors.New("private and public key do not match")
	}
	return nil
}

func readJavaPreKeys(path string) (*javaPreKeys, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	uri := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", uri.String())
	if err != nil {
		return nil, err
	}
	defer db.Close() //nolint:errcheck

	keys := &javaPreKeys{map[uint32][]byte{}, map[uint32][]byte{}, map[uint32][]byte{}}
	err = collectKeys(db, "SELECT key_id,0,public_key,private_key,x'' FROM pre_key", keys.ec, ecPreKeyRecord)
	if err == nil {
		err = collectKeys(db, "SELECT key_id,timestamp,public_key,private_key,signature FROM signed_pre_key", keys.signed, signedPreKeyRecord)
	}
	if err == nil {
		err = collectKeys(db, "SELECT key_id,0,serialized,x'',x'' FROM kyber_pre_key", keys.kyber, func(k javaKey) ([]byte, error) {
			record, err := libsignal.DeserializeKyberPreKeyRecord(k.public)
			if err != nil {
				return nil, err
			}
			record.Destroy()
			return k.public, nil
		})
	}
	return keys, err
}

type javaKey struct {
	id                         uint32
	timestamp                  uint64
	public, private, signature []byte
}

func collectKeys(db *sql.DB, query string, into map[uint32][]byte, convert func(javaKey) ([]byte, error)) error {
	rows, err := db.Query(query)
	if err != nil {
		return fmt.Errorf("read pre-keys: %w", err)
	}
	defer rows.Close() //nolint:errcheck
	for rows.Next() {
		var k javaKey
		if err := rows.Scan(&k.id, &k.timestamp, &k.public, &k.private, &k.signature); err != nil {
			return fmt.Errorf("read pre-key: %w", err)
		}
		if into[k.id] != nil {
			return fmt.Errorf("pre-key ID %d is used by both ACI and PNI", k.id)
		}
		if into[k.id], err = convert(k); err != nil {
			return fmt.Errorf("convert pre-key %d: %w", k.id, err)
		}
	}
	return rows.Err()
}

func ecPreKeyRecord(k javaKey) ([]byte, error) {
	pub, err := libsignal.DeserializePublicKey(k.public)
	if err != nil {
		return nil, err
	}
	defer pub.Destroy()
	priv, err := libsignal.DeserializePrivateKey(k.private)
	if err != nil {
		return nil, err
	}
	defer priv.Destroy()
	record, err := libsignal.NewPreKeyRecord(k.id, pub, priv)
	if err != nil {
		return nil, err
	}
	defer record.Destroy()
	return record.Serialize()
}

func signedPreKeyRecord(k javaKey) ([]byte, error) {
	pub, err := libsignal.DeserializePublicKey(k.public)
	if err != nil {
		return nil, err
	}
	defer pub.Destroy()
	priv, err := libsignal.DeserializePrivateKey(k.private)
	if err != nil {
		return nil, err
	}
	defer priv.Destroy()
	record, err := libsignal.NewSignedPreKeyRecord(k.id, k.timestamp, pub, priv, k.signature)
	if err != nil {
		return nil, err
	}
	defer record.Destroy()
	return record.Serialize()
}
