package signal

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/gwillem/signal-go/internal/libsignal"
)

const importACI = "11111111-2222-4333-8444-555555555555"

// keyPair returns a serialized private and public key.
func keyPair(t *testing.T) (priv, pub []byte) {
	t.Helper()
	k, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	p, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Destroy()
	if priv, err = k.Serialize(); err != nil {
		t.Fatal(err)
	}
	if pub, err = p.Serialize(); err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func sign(t *testing.T, priv, data []byte) []byte {
	t.Helper()
	k, err := libsignal.DeserializePrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	sig, err := k.Sign(data)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func kyberRecord(t *testing.T, id uint32, identity []byte) []byte {
	t.Helper()
	kp, err := libsignal.GenerateKyberKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer kp.Destroy()
	pub, err := kp.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Destroy()
	raw, err := pub.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := libsignal.NewKyberPreKeyRecord(id, 1, kp, sign(t, identity, raw))
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Destroy()
	out, err := rec.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// javaAccount writes a signal-cli account fixture. PNI key IDs start at pniBase.
func javaAccount(t *testing.T, pniBase uint32, edit func(map[string]any)) (file string, identity []byte, pool string) {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	file = filepath.Join(t.TempDir(), "123456")
	aciPriv, aciPub := keyPair(t)
	pniPriv, pniPub := keyPair(t)
	pool, err := libsignal.GenerateAccountEntropyPool()
	if err != nil {
		t.Fatal(err)
	}
	account := map[string]any{
		"registered": true, "number": "+15551234567", "deviceId": 1, "password": "secret",
		"profileKey": b64(bytes.Repeat([]byte{7}, 32)), "accountEntropyPool": pool,
		"mediaRootBackupKey": b64(bytes.Repeat([]byte{8}, 32)),
		"aciAccountData": map[string]any{
			"serviceId": importACI, "registrationId": 11, "activeSignedPreKeyId": 200, "activeLastResortKyberPreKeyId": 300,
			"identityPrivateKey": b64(aciPriv), "identityPublicKey": b64(aciPub),
		},
		"pniAccountData": map[string]any{
			"serviceId": "PNI:d87089ab-b587-4443-9c4a-000000000002", "registrationId": 12,
			"activeSignedPreKeyId": pniBase + 200, "activeLastResortKyberPreKeyId": pniBase + 300,
			"identityPrivateKey": b64(pniPriv), "identityPublicKey": b64(pniPub),
		},
	}
	if edit != nil {
		edit(account)
	}
	raw, err := json.Marshal(account)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file+".d", 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(file+".d", "account.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close() //nolint:errcheck
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TABLE pre_key (_id INTEGER PRIMARY KEY, account_id_type INTEGER, key_id INTEGER, public_key BLOB, private_key BLOB)`)
	exec(`CREATE TABLE signed_pre_key (_id INTEGER PRIMARY KEY, account_id_type INTEGER, key_id INTEGER, public_key BLOB, private_key BLOB, signature BLOB, timestamp INTEGER)`)
	exec(`CREATE TABLE kyber_pre_key (_id INTEGER PRIMARY KEY, account_id_type INTEGER, key_id INTEGER, serialized BLOB, is_last_resort INTEGER)`)
	for kind, identity := range [][]byte{aciPriv, pniPriv} {
		base := uint32(kind) * pniBase
		priv, pub := keyPair(t)
		exec(`INSERT INTO pre_key (account_id_type,key_id,public_key,private_key) VALUES (?,?,?,?)`, kind, base+100, pub, priv)
		priv, pub = keyPair(t)
		exec(`INSERT INTO signed_pre_key (account_id_type,key_id,public_key,private_key,signature,timestamp) VALUES (?,?,?,?,?,5)`, kind, base+200, pub, priv, sign(t, identity, pub))
		for _, id := range []uint32{base + 300, base + 301} {
			exec(`INSERT INTO kyber_pre_key (account_id_type,key_id,serialized,is_last_resort) VALUES (?,?,?,?)`, kind, id, kyberRecord(t, id, identity), id == base+300)
		}
	}
	return file, aciPub, pool
}

func TestImportSignalCLI(t *testing.T) {
	file, identity, pool := javaAccount(t, 1000, nil)
	dir := t.TempDir()
	c, err := ImportSignalCLI(file, WithDataDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.IdentityKey(); err != nil || !bytes.Equal(got, identity) {
		t.Fatal("identity key changed", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	// The account must be usable after reopening.
	c, err = Open("+15551234567", WithDataDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if c.DeviceID() != 1 || c.ACI() != importACI || c.password != "secret" {
		t.Fatal("wrong account", c.DeviceID(), c.ACI())
	}
	acct, err := c.store.LoadAccount()
	if err != nil {
		t.Fatal(err)
	}
	master, err := libsignal.StorageMasterKey(pool)
	if err != nil {
		t.Fatal(err)
	}
	if acct.PNI != "d87089ab-b587-4443-9c4a-000000000002" || acct.RegistrationID != 11 || acct.PNIRegistrationID != 12 ||
		acct.AccountEntropyPool != pool || !bytes.Equal(acct.MasterKey, master) || len(acct.ProfileKey) != 32 || len(acct.MediaRootBackupKey) != 32 ||
		acct.ACISignedPreKeyID != 200 || acct.ACIKyberPreKeyID != 300 || acct.PNISignedPreKeyID != 1200 || acct.PNIKyberPreKeyID != 1300 {
		t.Fatal("account fields lost")
	}
	for _, base := range []uint32{0, 1000} {
		pk, err := c.store.LoadPreKey(base + 100)
		if err != nil {
			t.Fatal(err)
		}
		pk.Destroy()
		spk, err := c.store.LoadSignedPreKey(base + 200)
		if err != nil {
			t.Fatal(err)
		}
		spk.Destroy()
		for _, id := range []uint32{base + 300, base + 301} {
			kpk, err := c.store.LoadKyberPreKey(id)
			if err != nil {
				t.Fatal(err)
			}
			kpk.Destroy()
		}
	}
	if _, err := ImportSignalCLI(file, WithDataDir(dir)); err == nil {
		t.Fatal("import replaced an existing account")
	}
}

func TestImportSignalCLIRejects(t *testing.T) {
	_, otherPub := keyPair(t)
	for name, tc := range map[string]struct {
		pniBase uint32
		edit    func(map[string]any)
		want    string
	}{
		"staging":       {1000, func(m map[string]any) { m["serviceEnvironment"] = "STAGING" }, "environment"},
		"no master key": {1000, func(m map[string]any) { m["accountEntropyPool"] = nil }, "master key"},
		"unregistered":  {1000, func(m map[string]any) { m["registered"] = false }, "not registered"},
		"no password":   {1000, func(m map[string]any) { m["password"] = "" }, "incomplete"},
		"identity mismatch": {1000, func(m map[string]any) {
			m["aciAccountData"].(map[string]any)["identityPublicKey"] = base64.StdEncoding.EncodeToString(otherPub)
		}, "identity"},
		"missing active key": {1000, func(m map[string]any) {
			m["aciAccountData"].(map[string]any)["activeSignedPreKeyId"] = 999
		}, "999"},
		"overlapping ids": {0, nil, "both"},
	} {
		t.Run(name, func(t *testing.T) {
			file, _, _ := javaAccount(t, tc.pniBase, tc.edit)
			dir := t.TempDir()
			_, err := ImportSignalCLI(file, WithDataDir(dir))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if list, err := ListAccounts(dir); err != nil || len(list) != 0 {
				t.Fatal("failed import left an account", list, err)
			}
		})
	}
}

func TestImportPrefersPINMasterKey(t *testing.T) {
	want := bytes.Repeat([]byte{9}, 32)
	file, _, _ := javaAccount(t, 1000, func(m map[string]any) {
		m["pinMasterKey"] = base64.StdEncoding.EncodeToString(want)
		m["serviceEnvironment"] = "LIVE"
	})
	c, err := ImportSignalCLI(file, WithDataDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if acct, err := c.store.LoadAccount(); err != nil || !bytes.Equal(acct.MasterKey, want) {
		t.Fatal("wrong master key", err)
	}
}

func TestRefreshPreKeysAfterImport(t *testing.T) {
	file, _, _ := javaAccount(t, 1000, nil)
	var uploads []uint32
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var body struct {
			SignedPreKey struct {
				KeyID uint32 `json:"keyId"`
			} `json:"signedPreKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		uploads = append(uploads, body.SignedPreKey.KeyID)
	}))
	defer srv.Close()
	c, err := ImportSignalCLI(file, WithDataDir(t.TempDir()), WithAPIURL(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close() //nolint:errcheck
	if err := c.RefreshPreKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(uploads, []uint32{200, 1200}) {
		t.Fatal("uploaded", uploads)
	}
}
