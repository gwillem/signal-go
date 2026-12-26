package signalservice

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
)

// dataMessage returns the data payload for both original messages and edits.
func dataMessage(content *proto.Content) *proto.DataMessage {
	if edit := content.GetEditMessage(); edit != nil {
		return edit.GetDataMessage()
	}
	return content.GetDataMessage()
}

func prepareData(dm *proto.DataMessage, timestamp uint64, profile []byte) {
	dm.Timestamp = &timestamp
	if dm.ExpireTimer == nil {
		dm.ExpireTimer = pb.Uint32(0)
	}
	if dm.ExpireTimerVersion == nil {
		dm.ExpireTimerVersion = pb.Uint32(1)
	}
	if dm.RequiredProtocolVersion == nil {
		dm.RequiredProtocolVersion = pb.Uint32(0)
	}
	if len(profile) > 0 {
		dm.ProfileKey = profile
	}
}

func sentTranscript(content *proto.Content, timestamp uint64) *proto.SyncMessage_Sent {
	// Linked devices may learn that view-once media was sent, but must
	// never receive the pointer and key needed to download the media.
	if dataMessage(content).GetIsViewOnce() {
		content = pb.Clone(content).(*proto.Content)
		dataMessage(content).Attachments = nil
	}
	return &proto.SyncMessage_Sent{Timestamp: &timestamp, Message: content.DataMessage, EditMessage: content.EditMessage, StoryMessage: content.StoryMessage}
}

// SendContent reuses the ordinary sealed sender and device retry paths.
// The payload is cloned because each target has its own delivery context.
func (s *Service) SendContent(ctx context.Context, target string, group bool, content *proto.Content, timestamp uint64, notifySelf, noUrgent bool) error {
	if content == nil || timestamp == 0 {
		return fmt.Errorf("content and timestamp are required")
	}
	msg := pb.Clone(content).(*proto.Content)
	if group {
		gs := *s.groupSender
		gs.nonUrgent = noUrgent || msg.TypingMessage != nil
		return gs.sendGroupContent(ctx, target, msg, timestamp)
	}
	snd := *s.sender
	needsSync := s.localDeviceID > 1
	snd.needsSync = &needsSync
	snd.nonUrgent = noUrgent || msg.ReceiptMessage != nil || msg.TypingMessage != nil
	snd.online = msg.TypingMessage != nil
	snd.implicit = msg.ReceiptMessage != nil || msg.TypingMessage != nil
	if typing := msg.TypingMessage; typing != nil {
		typing.Timestamp = &timestamp
	}
	if dm := dataMessage(msg); dm != nil {
		if dm.ExpireTimer == nil && s.store != nil {
			secs, version, err := s.store.ContactTimer(target)
			if err != nil {
				return err
			}
			if version > 0 {
				dm.ExpireTimer = &secs
				dm.ExpireTimerVersion = &version
			}
		}
		if err := snd.prepareMessage(msg, timestamp); err != nil {
			return err
		}
		if target == s.localACI && !notifySelf {
			sent := sentTranscript(msg, timestamp)
			sent.DestinationServiceId = &target
			sent.UnidentifiedStatus = []*proto.SyncMessage_Sent_UnidentifiedDeliveryStatus{{DestinationServiceId: &target, Unidentified: pb.Bool(false)}}
			msg = &proto.Content{SyncMessage: &proto.SyncMessage{Sent: sent}}
		}
	}
	if msg.SyncMessage != nil && target != s.localACI {
		return fmt.Errorf("sync target must be local account")
	}
	if msg.SyncMessage != nil {
		padSync(msg.SyncMessage)
	}
	raw, err := pb.Marshal(msg)
	if err != nil {
		return err
	}
	if dm := dataMessage(msg); s.sendLog && target != s.localACI && dm != nil && !dm.GetIsViewOnce() && dm.GetExpireTimer() == 0 && dm.GroupV2 == nil {
		snd.remember = func(list *outgoingMessageList) {
			devices := make([]int, 0, len(list.Messages))
			for _, m := range list.Messages {
				devices = append(devices, m.DestinationDeviceID)
			}
			if err := s.store.RememberSent(target, devices, timestamp, raw, list.Urgent); err != nil {
				logf(s.logger, "could not save sent message for retry: %v", err)
			}
		}
	}
	dumpContent(snd.debugDir, "send", target, timestamp, raw, snd.logger)
	if err = snd.sendWithSealedFallback(ctx, target, raw, timestamp); err != nil {
		return err
	}
	if target == s.localACI || dataMessage(msg) == nil {
		return nil
	}
	if !needsSync {
		devices, _ := snd.dataStore.GetDevices(s.localACI)
		needsSync = len(devices) > 0
	}
	if needsSync {
		// Delivery already succeeded. Do not retry the original message if
		// a linked device is unavailable while sending its transcript.
		if err := snd.syncDirect(ctx, target, msg, timestamp); err != nil {
			logf(s.logger, "sent transcript failed: %v", err)
		}
	}
	return nil
}

func (snd *Sender) contentHint() uint32 {
	if snd.implicit {
		return libsignal.ContentHintImplicit
	}
	return libsignal.ContentHintResendable
}

func (snd *Sender) syncDirect(ctx context.Context, target string, content *proto.Content, timestamp uint64) error {
	id, err := uuid.Parse(strings.TrimPrefix(target, "PNI:"))
	if err != nil {
		return err
	}
	dest := id[:]
	status := &proto.SyncMessage_Sent_UnidentifiedDeliveryStatus{Unidentified: pb.Bool(false)}
	if strings.HasPrefix(target, "PNI:") {
		dest = append([]byte{1}, dest...)
		addr, err := libsignal.NewAddress(target, 1)
		if err != nil {
			return err
		}
		defer addr.Destroy()
		key, err := snd.cryptoStore.GetIdentityKey(addr)
		if err != nil {
			return err
		}
		if key != nil {
			defer key.Destroy()
			status.DestinationPniIdentityKey, err = key.Serialize()
			if err != nil {
				return err
			}
		}
	}
	status.DestinationServiceIdBinary = dest
	sent := sentTranscript(content, timestamp)
	sent.DestinationServiceIdBinary = dest
	sent.UnidentifiedStatus = []*proto.SyncMessage_Sent_UnidentifiedDeliveryStatus{status}
	if contact, err := snd.dataStore.GetContactByACI(target); err == nil && contact != nil && contact.Number != "" {
		sent.DestinationE164 = &contact.Number
	}
	sync := &proto.SyncMessage{Sent: sent}
	padSync(sync)
	raw, err := pb.Marshal(&proto.Content{SyncMessage: sync})
	if err != nil {
		return err
	}
	sender := *snd
	sender.nonUrgent = true
	sender.implicit = true
	sender.needsSync = nil
	sender.remember = nil
	return sender.sendEncryptedMessageWithTimestamp(ctx, snd.localACI, raw, timestamp)
}

// UpdateExpiration changes the direct conversation's timer. A recipient can
// discard a late update by comparing the monotonically increasing version.
func (s *Service) UpdateExpiration(ctx context.Context, id string, seconds uint32) error {
	_, version, err := s.store.ContactTimer(id)
	if err != nil {
		return err
	}
	version = max(1, version) + 1
	if version == 0 {
		return fmt.Errorf("expiration version exhausted")
	}
	dm := &proto.DataMessage{Flags: pb.Uint32(uint32(proto.DataMessage_EXPIRATION_TIMER_UPDATE)), ExpireTimer: &seconds, ExpireTimerVersion: &version}
	if err = s.SendContent(ctx, id, false, &proto.Content{DataMessage: dm}, uint64(time.Now().UnixMilli()), false, false); err != nil {
		return err
	}
	return s.store.SaveContactTimer(id, seconds, version)
}
