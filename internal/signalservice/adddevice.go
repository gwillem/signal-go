package signalservice

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

// InitPrimarySecrets creates the account-wide keys once, on a fresh primary.
// Never rotate a pre-existing master key when linking a new device.
func InitPrimarySecrets(acct *store.Account) error {
	if acct.DeviceID != 1 || len(acct.MasterKey) != 0 || acct.AccountEntropyPool != "" || len(acct.MediaRootBackupKey) > 0 {
		return errors.New("expected a fresh primary account")
	}
	pool, err := libsignal.GenerateAccountEntropyPool()
	if err != nil {
		return err
	}
	master, err := libsignal.StorageMasterKey(pool)
	if err != nil {
		return err
	}
	acct.AccountEntropyPool = pool
	acct.MasterKey = master
	acct.MediaRootBackupKey = make([]byte, 32)
	rand.Read(acct.MediaRootBackupKey)
	return nil
}

func parseDeviceLink(link string) (string, []byte, error) {
	invalid := errors.New("invalid device link URI")
	u, err := url.Parse(link)
	if err != nil || u.User != nil || u.Fragment != "" {
		return "", nil, invalid
	}
	if !(u.Scheme == "sgnl" && u.Host == "linkdevice" && (u.Path == "" || u.Path == "/")) && !(u.Scheme == "tsdevice" && u.Host == "" && u.Path == "/") {
		return "", nil, invalid
	}
	params, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(params["uuid"]) != 1 || len(params["pub_key"]) != 1 {
		return "", nil, invalid
	}
	// Provisioning addresses are opaque. Older clients emit unescaped '+'.
	address := strings.ReplaceAll(params.Get("uuid"), " ", "+")
	if len(address) == 0 || len(address) > 256 || address == "." || address == ".." || strings.ContainsAny(address, "\r\n\x00") {
		return "", nil, invalid
	}
	key, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(strings.ReplaceAll(params.Get("pub_key"), " ", "+"), "="))
	if err != nil || len(key) != 33 || key[0] != 5 {
		return "", nil, invalid
	}
	return address, key, nil
}

func (s *Service) AddDevice(ctx context.Context, link string) error {
	if s.localDeviceID != 1 {
		return errors.New("only a primary device can link a new device")
	}
	address, key, err := parseDeviceLink(link)
	if err != nil {
		return err
	}
	acct, err := s.store.LoadAccount()
	if err != nil {
		return err
	}
	if acct == nil || acct.DeviceID != 1 || acct.ACI != s.localACI {
		return errors.New("primary account unavailable")
	}
	if len(acct.MasterKey) == 0 {
		if err = InitPrimarySecrets(acct); err != nil {
			return err
		}
		if err = s.store.SaveAccount(acct); err != nil {
			return err
		}
	}
	aci, err := uuid.Parse(acct.ACI)
	if err != nil {
		return err
	}
	pni, err := uuid.Parse(strings.TrimPrefix(acct.PNI, "PNI:"))
	if err != nil {
		return err
	}
	if len(acct.ProfileKey) != 32 || len(acct.ACIIdentityKeyPrivate) != 32 || len(acct.PNIIdentityKeyPrivate) != 32 || len(acct.ACIIdentityKeyPublic) != 33 || len(acct.PNIIdentityKeyPublic) != 33 || len(acct.MediaRootBackupKey) != 32 || len(acct.MasterKey) != 32 {
		return errors.New("missing primary account keys")
	}
	cfg, err := s.store.Configuration()
	if err != nil {
		return err
	}
	var code struct{ VerificationCode string }
	status, err := s.transport.GetJSON(ctx, "/v1/devices/provisioning/code", &s.auth, &code)
	if err != nil {
		return err
	}
	if status != 200 || code.VerificationCode == "" {
		return fmt.Errorf("device verification code unavailable (status %d)", status)
	}
	msg := &proto.ProvisionMessage{
		AciIdentityKeyPublic: acct.ACIIdentityKeyPublic, AciIdentityKeyPrivate: acct.ACIIdentityKeyPrivate,
		PniIdentityKeyPublic: acct.PNIIdentityKeyPublic, PniIdentityKeyPrivate: acct.PNIIdentityKeyPrivate,
		Aci: pb.String(aci.String()), Pni: pb.String(pni.String()), AciBinary: aci[:], PniBinary: pni[:],
		Number: &acct.Number, ProvisioningCode: &code.VerificationCode, ProfileKey: acct.ProfileKey,
		ReadReceipts: cfg.ReadReceipts, ProvisioningVersion: pb.Uint32(uint32(proto.ProvisioningVersion_CURRENT)),
		MasterKey: acct.MasterKey, AccountEntropyPool: &acct.AccountEntropyPool, MediaRootBackupKey: acct.MediaRootBackupKey,
	}
	if acct.AccountEntropyPool == "" {
		msg.AccountEntropyPool = nil
	}
	plain, err := pb.Marshal(msg)
	if err != nil {
		return err
	}
	defer clear(plain)
	envelope, err := libsignal.EncryptProvisionMessage(key, plain)
	if err != nil {
		return err
	}
	_, status, err = s.transport.PutJSON(ctx, "/v1/provisioning/"+url.PathEscape(address), map[string][]byte{"body": envelope}, &s.auth)
	if err != nil {
		return err
	}
	if status != 200 && status != 204 {
		return fmt.Errorf("link device: status %d", status)
	}
	return nil
}
