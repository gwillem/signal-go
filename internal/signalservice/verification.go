package signalservice

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

// verificationPayloads follows SignalServiceMessageSender.sendVerifiedSyncMessage.
// The peer receives only a padded null message. Other devices receive a copy
// of that null message along with the key and verification status.
func verificationPayloads(aci uuid.UUID, key []byte, verified bool) ([]byte, []byte, error) {
	null, err := paddedNullMessage()
	if err != nil {
		return nil, nil, err
	}
	peer, err := pb.Marshal(&proto.Content{NullMessage: null})
	if err != nil {
		return nil, nil, err
	}
	copyNull, err := pb.Marshal(null)
	if err != nil {
		return nil, nil, err
	}
	state := proto.Verified_DEFAULT
	if verified {
		state = proto.Verified_VERIFIED
	}
	sync := &proto.SyncMessage{Verified: &proto.Verified{DestinationAciBinary: aci[:], IdentityKey: key, NullMessage: copyNull, State: &state}}
	padSync(sync)
	local, err := pb.Marshal(&proto.Content{SyncMessage: sync})
	return peer, local, err
}

func (s *Service) SyncVerification(ctx context.Context, address string, key []byte, verified bool) error {
	aci, err := uuid.Parse(address)
	if err != nil || aci == uuid.Nil || aci.String() == s.localACI {
		return errors.New("verification requires a remote ACI")
	}
	peer, local, err := verificationPayloads(aci, key, verified)
	if err != nil {
		return err
	}
	ts := uint64(time.Now().UnixMilli())
	sender := *s.sender
	needsSync := s.localDeviceID > 1
	sender.needsSync = &needsSync
	sender.implicit = true
	sender.nonUrgent = true
	if err := sender.sendEncryptedMessageWithTimestamp(ctx, aci.String(), peer, ts); err != nil {
		return err
	}
	if !needsSync {
		devices, err := s.store.GetDevices(s.localACI)
		if err != nil || len(devices) == 0 {
			return err
		}
	}
	sender.needsSync = nil
	return sender.sendEncryptedMessageWithTimestamp(ctx, s.localACI, local, ts)
}

func (r *Receiver) applyVerification(v *proto.Verified) error {
	aci, err := uuid.Parse(serviceID(v.DestinationAciBinary, v.GetDestinationAci()))
	if err != nil || aci == uuid.Nil || aci.String() == r.localACI || len(v.IdentityKey) != 33 || v.State == nil {
		return errors.New("invalid verification sync")
	}
	var level int
	switch v.GetState() {
	case proto.Verified_DEFAULT:
		level = store.Trusted
	case proto.Verified_VERIFIED:
		level = store.Verified
	case proto.Verified_UNVERIFIED:
		level = store.Untrusted
	default:
		return errors.New("unknown verification state")
	}
	return r.dataStore.ApplyIdentityTrust(aci.String(), v.IdentityKey, level)
}
