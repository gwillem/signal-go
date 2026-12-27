package signalservice

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func (s *Service) retryGroupMessages(ctx context.Context, id string, device uint32, ts uint64) error {
	address := fmt.Sprintf("%s.%d", id, device)
	var messages []store.GroupSend
	if s.sendLog {
		var err error
		messages, err = s.store.GroupSends(id, device, ts)
		if err != nil {
			return err
		}
	}
	if len(messages) == 0 {
		// No record identifies a specific group. Re-share on the next send.
		return s.store.ClearSenderKeySharedWith(address)
	}
	var failures []error
	for _, msg := range messages {
		if err := s.retryGroupMessage(ctx, id, address, ts, msg); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (s *Service) retryGroupMessage(ctx context.Context, id, address string, ts uint64, msg store.GroupSend) error {
	dist, err := uuid.Parse(msg.Distribution)
	if err != nil {
		return err
	}
	if err := s.store.ClearDistributionForDevice(dist, address); err != nil {
		return err
	}
	var content proto.Content
	if err := pb.Unmarshal(msg.Content, &content); err != nil {
		return err
	}
	dm := dataMessage(&content)
	if dm.GetTimestamp() != ts || dm.GetIsViewOnce() || dm.GetExpireTimer() != 0 {
		return nil
	}
	original, _, err := groupParams(dm.GetGroupV2().GetMasterKey())
	if err != nil {
		return err
	}
	group, err := s.store.GetGroup(original.GroupID)
	if err != nil || group == nil || group.DistributionID != msg.Distribution {
		return err
	}
	blocked, err := s.store.BlockList()
	if err != nil || blocked.Contains(group.GroupID, id) {
		return err
	}
	// Recheck both memberships against the current authenticated group state
	// before sharing a sender key. Local cached state can predate a removal.
	if err := s.groupSender.fetchGroupDetails(ctx, group); err != nil {
		return err
	}
	if group.Terminated || !slices.Contains(group.MemberACIs, id) || !slices.Contains(group.MemberACIs, s.localACI) {
		return nil
	}
	local, err := libsignal.NewAddress(s.localACI, uint32(s.localDeviceID))
	if err != nil {
		return err
	}
	defer local.Destroy()
	skdm, err := libsignal.CreateSenderKeyDistributionMessage(local, dist, s.store)
	if err != nil {
		return err
	}
	defer skdm.Destroy()
	content.SenderKeyDistributionMessage, err = skdm.Serialize()
	if err != nil {
		return err
	}
	data, err := pb.Marshal(&content)
	if err != nil {
		return err
	}
	sender := *s.sender
	sender.retryGroupID, err = hex.DecodeString(group.GroupID)
	if err != nil {
		return err
	}
	sender.nonUrgent = !msg.Urgent
	sender.remember = func(list *outgoingMessageList) {
		var addresses []string
		for _, out := range list.Messages {
			addresses = append(addresses, fmt.Sprintf("%s.%d", id, out.DestinationDeviceID))
		}
		if err := s.store.MarkSenderKeySharedWith(dist, addresses); err != nil {
			logf(s.logger, "record sender-key resend: %v", err)
		}
	}
	return sender.sendWithSealedFallback(ctx, id, data, ts)
}
