package signalservice

import (
	"context"
	"fmt"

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
		return s.groupSender.sendGroupContent(ctx, target, msg, timestamp)
	}
	snd := *s.sender
	snd.nonUrgent = noUrgent || msg.ReceiptMessage != nil || msg.TypingMessage != nil
	snd.online = msg.TypingMessage != nil
	snd.implicit = msg.ReceiptMessage != nil || msg.TypingMessage != nil
	if typing := msg.TypingMessage; typing != nil {
		typing.Timestamp = &timestamp
	}
	if dm := dataMessage(msg); dm != nil {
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
	raw, err := pb.Marshal(msg)
	if err != nil {
		return err
	}
	dumpContent(snd.debugDir, "send", target, timestamp, raw, snd.logger)
	return snd.sendWithSealedFallback(ctx, target, raw, timestamp)
}

func (snd *Sender) contentHint() uint32 {
	if snd.implicit {
		return libsignal.ContentHintImplicit
	}
	return libsignal.ContentHintResendable
}
