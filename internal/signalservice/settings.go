package signalservice

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
)

func blockMessage(list store.BlockList) *proto.SyncMessage_Blocked {
	msg := &proto.SyncMessage_Blocked{}
	for id, ts := range list {
		switch {
		case strings.HasPrefix(id, "+"):
			msg.Numbers = append(msg.Numbers, id)
			msg.BlockedE164S = append(msg.BlockedE164S, &proto.SyncMessage_Blocked_BlockedE164{E164: &id, Timestamp: &ts})
		case len(id) == 64:
			raw, err := hex.DecodeString(id)
			if err != nil {
				continue
			}
			msg.GroupIds = append(msg.GroupIds, raw)
			msg.BlockedGroups = append(msg.BlockedGroups, &proto.SyncMessage_Blocked_BlockedGroup{GroupId: raw, Timestamp: &ts})
		default:
			aci, err := uuid.Parse(id)
			if err != nil {
				continue
			}
			msg.AcisBinary = append(msg.AcisBinary, aci[:])
			msg.BlockedAcis = append(msg.BlockedAcis, &proto.SyncMessage_Blocked_BlockedAci{AciBinary: aci[:], Timestamp: &ts})
		}
	}
	return msg
}

func parseBlockList(msg *proto.SyncMessage_Blocked) store.BlockList {
	list := store.BlockList{}
	addACI := func(raw []byte, ts uint64) {
		if id, err := uuid.FromBytes(raw); err == nil && id != uuid.Nil {
			list[id.String()] = ts
		}
	}
	addNumber := func(number string, ts uint64) {
		if strings.HasPrefix(number, "+") {
			list[number] = ts
		}
	}
	addGroup := func(raw []byte, ts uint64) {
		if len(raw) == 32 {
			list[hex.EncodeToString(raw)] = ts
		}
	}
	if len(msg.BlockedAcis) > 0 {
		for _, x := range msg.BlockedAcis {
			addACI(x.AciBinary, x.GetTimestamp())
		}
	} else {
		for _, raw := range msg.AcisBinary {
			addACI(raw, 0)
		}
		for _, id := range msg.Acis {
			if aci, err := uuid.Parse(id); err == nil {
				addACI(aci[:], 0)
			}
		}
	}
	if len(msg.BlockedE164S) > 0 {
		for _, x := range msg.BlockedE164S {
			addNumber(x.GetE164(), x.GetTimestamp())
		}
	} else {
		for _, n := range msg.Numbers {
			addNumber(n, 0)
		}
	}
	if len(msg.BlockedGroups) > 0 {
		for _, x := range msg.BlockedGroups {
			addGroup(x.GroupId, x.GetTimestamp())
		}
	} else {
		for _, g := range msg.GroupIds {
			addGroup(g, 0)
		}
	}
	return list
}

func (s *Service) SetBlocked(ctx context.Context, ids []string, blocked bool) error {
	if s.localDeviceID != 1 {
		return fmt.Errorf("this command requires a primary device")
	}
	list, err := s.store.BlockList()
	if err != nil {
		return err
	}
	for _, id := range ids {
		if blocked {
			if !list.Contains(id) {
				list[id] = uint64(time.Now().UnixMilli())
			}
		} else {
			delete(list, id)
		}
	}
	if err = s.store.SaveBlockList(list); err != nil {
		return err
	}
	return s.sendSync(ctx, &proto.SyncMessage{Blocked: blockMessage(list)})
}

func (s *Service) UpdateConfiguration(ctx context.Context, cfg store.Configuration) error {
	if s.localDeviceID != 1 {
		return fmt.Errorf("this command requires a primary device")
	}
	if err := s.store.UpdateConfiguration(cfg); err != nil {
		return err
	}
	cfg, err := s.store.Configuration()
	if err != nil {
		return err
	}
	return s.sendSync(ctx, &proto.SyncMessage{Configuration: &proto.SyncMessage_Configuration{
		ReadReceipts: cfg.ReadReceipts, TypingIndicators: cfg.TypingIndicators, UnidentifiedDeliveryIndicators: cfg.UnidentifiedDeliveryIndicators, LinkPreviews: cfg.LinkPreviews}})
}

// Ignore blocked senders and groups before saving profile keys or downloading media.
func (r *Receiver) blocked(sender string, content *proto.Content) (bool, error) {
	list, err := r.dataStore.BlockList()
	if err != nil || len(list) == 0 {
		return false, err
	}
	if list.Contains(sender, hex.EncodeToString(content.GetTypingMessage().GetGroupId())) {
		return true, nil
	}
	contact, err := r.dataStore.GetContactByACI(sender)
	if err != nil {
		return false, err
	}
	if contact != nil && list.Contains(contact.Number) {
		return true, nil
	}
	group := dataMessage(content).GetGroupV2()
	if group == nil {
		group = content.GetStoryMessage().GetGroup()
	}
	if key := group.GetMasterKey(); len(key) == 32 {
		id, err := libsignal.GroupIdentifierFromMasterKey(libsignal.GroupMasterKey(key))
		if err != nil {
			return false, err
		}
		return list.Contains(id.String()), nil
	}
	return false, nil
}
