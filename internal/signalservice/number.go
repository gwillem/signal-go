package signalservice

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

type changeNumberRequest struct {
	Session          string                      `json:"sessionId"`
	Number           string                      `json:"number"`
	RegistrationLock string                      `json:"reglock,omitempty"`
	Identity         []byte                      `json:"pniIdentityKey"`
	Messages         []outgoingMessage           `json:"deviceMessages"`
	Signed           map[int]*SignedPreKeyEntity `json:"devicePniSignedPrekeys"`
	Kyber            map[int]*KyberPreKeyEntity  `json:"devicePniPqLastResortPrekeys"`
	RegistrationIDs  map[int]int                 `json:"pniRegistrationIds"`
}

func (s *Service) StartChangeNumber(ctx context.Context, number string, voice bool, captcha string) error {
	if s.localDeviceID != 1 {
		return errors.New("number change requires a primary account")
	}
	pending, err := s.store.PendingNumberChange()
	if err != nil {
		return err
	}
	if pending != nil && len(pending.DeviceData) > 0 {
		applied, err := s.reconcileNumber(ctx, pending)
		if err != nil {
			return err
		}
		if applied {
			return errors.New("previous number change already applied")
		}
	}
	delivery := "sms"
	if voice {
		delivery = "voice"
	}
	session, err := RequestRegistration(ctx, s.transport.baseURL, number, delivery, func() (string, error) {
		if captcha == "" {
			return "", errors.New("captcha required, use --captcha")
		}
		return strings.TrimPrefix(captcha, "signalcaptcha://"), nil
	}, s.httpTransport, s.logger)
	if err != nil {
		return err
	}
	return s.store.StageNumberChange(store.PendingNumberChange{Number: number, Session: session})
}

// Keep PNI pre-keys in the existing separate ID range of the Go store.
func newPNIPreKeyID() uint32 {
	var b [4]byte
	rand.Read(b[:])
	return 0x01000000 | (binary.BigEndian.Uint32(b[:]) & 0xffffff)
}

func (r *changeNumberRequest) deviceChange(id int, pair *libsignal.IdentityKeyPair) (*proto.SyncMessage_PniChangeNumber, error) {
	keys, err := generatePreKeySet(pair.PrivateKey, newPNIPreKeyID(), newPNIPreKeyID())
	if err != nil {
		return nil, err
	}
	defer keys.SignedPreKey.Destroy()
	defer keys.KyberLastResort.Destroy()
	r.Signed[id], err = signedPreKeyToEntity(keys.SignedPreKey)
	if err != nil {
		return nil, err
	}
	r.Kyber[id], err = kyberPreKeyToEntity(keys.KyberLastResort)
	if err != nil {
		return nil, err
	}
	reg := generateRegistrationID()
	for slices.Contains(slices.Collect(maps.Values(r.RegistrationIDs)), reg) {
		reg = generateRegistrationID()
	}
	r.RegistrationIDs[id] = reg
	change := &proto.SyncMessage_PniChangeNumber{NewE164: &r.Number, RegistrationId: pb.Uint32(uint32(reg))}
	change.IdentityKeyPair, err = pair.Serialize()
	if err != nil {
		return nil, err
	}
	change.SignedPreKey, err = keys.SignedPreKey.Serialize()
	if err != nil {
		return nil, err
	}
	change.LastResortKyberPreKey, err = keys.KyberLastResort.Serialize()
	return change, err
}

func (s *Service) numberRequest(ctx context.Context, pending *store.PendingNumberChange, devices []int) (*changeNumberRequest, error) {
	pair, err := libsignal.GenerateIdentityKeyPair()
	if err != nil {
		return nil, err
	}
	defer pair.Destroy()
	pub, err := pair.PublicKey.Serialize()
	if err != nil {
		return nil, err
	}
	r := &changeNumberRequest{Session: pending.Session, Number: pending.Number, Identity: pub, Messages: []outgoingMessage{}, Signed: map[int]*SignedPreKeyEntity{}, Kyber: map[int]*KyberPreKeyEntity{}, RegistrationIDs: map[int]int{}}
	for _, device := range append([]int{1}, devices...) {
		if device < 1 || device > 127 || r.RegistrationIDs[device] != 0 {
			return nil, errors.New("invalid or duplicate device ID")
		}
		change, err := r.deviceChange(device, pair)
		if err != nil {
			return nil, err
		}
		if device == 1 {
			pending.DeviceData, err = pb.Marshal(change)
			if err != nil {
				return nil, err
			}
			continue
		}
		sync := &proto.SyncMessage{PniChangeNumber: change}
		padSync(sync)
		content, err := pb.Marshal(&proto.Content{SyncMessage: sync})
		if err != nil {
			return nil, err
		}
		messages, err := s.sender.encryptForDevices(ctx, s.localACI, content, []int{device}, s.sender.cryptoStore)
		if err != nil {
			return nil, err
		}
		r.Messages = append(r.Messages, messages...)
	}
	return r, nil
}

func (s *Service) FinishChangeNumber(ctx context.Context, number, code, pin string) error {
	if s.localDeviceID != 1 {
		return errors.New("number change requires a primary account")
	}
	pending, err := s.store.PendingNumberChange()
	if err != nil {
		return err
	}
	if pending == nil || pending.Number != number {
		return errors.New("run startChangeNumber with this number first")
	}
	if len(pending.DeviceData) != 0 {
		done, err := s.reconcileNumber(ctx, pending)
		if err != nil || done {
			return err
		}
	}
	if err = verifySession(ctx, s.transport, pending.Session, strings.ReplaceAll(code, "-", "")); err != nil {
		return err
	}
	devices, skip := s.sender.initialDevices(s.localACI, true)
	return s.sender.withDeviceRetry(s.localACI, devices, skip, func(ids []int) error {
		req, err := s.numberRequest(ctx, pending, ids)
		if err != nil {
			return err
		}
		if err = s.store.StageNumberChange(*pending); err != nil {
			return err
		}
		submit := func() ([]byte, int, error) { return s.transport.PutJSON(ctx, "/v2/accounts/number", req, &s.auth) }
		data, status, err := submit()
		if err == nil && status == http.StatusLocked {
			req.RegistrationLock, _, err = s.recoverRegistrationLock(ctx, data, pin)
			if err != nil {
				return err
			}
			data, status, err = submit()
		}
		if err != nil {
			done, check := s.reconcileNumber(ctx, pending)
			if done {
				return check
			}
			return fmt.Errorf("number change not confirmed, rerun finishChangeNumber to reconcile: %w", err)
		}
		switch status {
		case http.StatusConflict:
			var mismatch mismatchedDevicesError
			if json.Unmarshal(data, &mismatch) == nil {
				return &mismatch
			}
		case http.StatusGone:
			var stale staleDevicesError
			if json.Unmarshal(data, &stale) == nil {
				return &stale
			}
		case http.StatusOK:
			var response primaryRegistrationResponse
			if json.Unmarshal(data, &response) != nil || response.UUID != s.localACI || response.Number != number {
				return errors.New("unexpected number change response, rerun finishChangeNumber to reconcile")
			}
			return s.applyNumberData(pending, response.PNI)
		}
		return fmt.Errorf("change number: status %d", status)
	})
}

// A response can be lost after a successful change. Never generate another
// identity until the authenticated account state has been checked.
func (s *Service) reconcileNumber(ctx context.Context, pending *store.PendingNumberChange) (bool, error) {
	var current primaryRegistrationResponse
	status, err := s.transport.GetJSON(ctx, "/v1/accounts/whoami", &s.auth, &current)
	if err != nil {
		return false, err
	}
	if status != 200 || current.UUID != s.localACI || current.Number == "" {
		return false, errors.New("unable to confirm current phone number")
	}
	if current.Number != pending.Number {
		return false, nil
	}
	return true, s.applyNumberData(pending, current.PNI)
}

func (s *Service) applyNumberData(pending *store.PendingNumberChange, pni string) error {
	var change proto.SyncMessage_PniChangeNumber
	if err := pb.Unmarshal(pending.DeviceData, &change); err != nil {
		return err
	}
	if change.GetNewE164() != pending.Number {
		return errors.New("pending number mismatch")
	}
	return s.applyNumberChange(&change, pni)
}

func (s *Service) applyNumberChange(change *proto.SyncMessage_PniChangeNumber, pni string) error {
	id, err := uuid.Parse(strings.TrimPrefix(pni, "PNI:"))
	n := change.GetNewE164()
	if err != nil || id == uuid.Nil || len(n) < 8 || len(n) > 16 || n[0] != '+' || strings.Trim(n[1:], "0123456789") != "" || change.GetRegistrationId() == 0 {
		return errors.New("invalid phone identity change")
	}
	pair, err := libsignal.DeserializeIdentityKeyPair(change.IdentityKeyPair)
	if err != nil {
		return err
	}
	defer pair.Destroy()
	pub, err := pair.PublicKey.Serialize()
	if err != nil {
		return err
	}
	priv, err := pair.PrivateKey.Serialize()
	if err != nil {
		return err
	}
	spk, err := libsignal.DeserializeSignedPreKeyRecord(change.SignedPreKey)
	if err != nil {
		return err
	}
	defer spk.Destroy()
	kpk, err := libsignal.DeserializeKyberPreKeyRecord(change.LastResortKyberPreKey)
	if err != nil {
		return err
	}
	defer kpk.Destroy()
	sid, err := spk.ID()
	if err != nil {
		return err
	}
	kid, err := kpk.ID()
	if err != nil {
		return err
	}
	if sid == 1 || kid == 1 {
		return errors.New("phone pre-key conflicts with account identity")
	}
	err = s.store.CommitNumberChange(s.localACI, id.String(), n, int(change.GetRegistrationId()), priv, pub, sid, change.SignedPreKey, kid, change.LastResortKyberPreKey)
	if err == nil && s.numberChanged != nil {
		s.numberChanged(n)
	}
	return err
}
