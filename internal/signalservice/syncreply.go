package signalservice

import (
	"context"
	"fmt"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
)

func configurationMessage(cfg store.Configuration) *proto.SyncMessage {
	return &proto.SyncMessage{Configuration: &proto.SyncMessage_Configuration{
		ReadReceipts: cfg.ReadReceipts, TypingIndicators: cfg.TypingIndicators,
		UnidentifiedDeliveryIndicators: cfg.UnidentifiedDeliveryIndicators, LinkPreviews: cfg.LinkPreviews}}
}

// Only handle requests authenticated as a linked device of this account.
// Contacts require a separate attachment upload. The remaining requests
// are small enough to send as ordinary encrypted sync messages.
func (s *Service) replyToSync(ctx context.Context, sender string, device uint32, kind proto.SyncMessage_Request_Type) error {
	if s.localDeviceID != 1 || sender == "" || sender != s.localACI || device <= 1 || device > 127 {
		return nil
	}
	if kind == proto.SyncMessage_Request_CONTACTS {
		return s.SendContacts(ctx)
	}
	replies, err := s.syncReplies(kind)
	if err != nil {
		return err
	}
	for _, message := range replies {
		if err := s.sendSync(ctx, message); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) syncReplies(kind proto.SyncMessage_Request_Type) ([]*proto.SyncMessage, error) {
	switch kind {
	case proto.SyncMessage_Request_BLOCKED:
		list, err := s.store.BlockList()
		if err != nil {
			return nil, err
		}
		return []*proto.SyncMessage{{Blocked: blockMessage(list)}}, nil
	case proto.SyncMessage_Request_CONFIGURATION:
		cfg, err := s.store.Configuration()
		if err != nil {
			return nil, err
		}
		replies := []*proto.SyncMessage{configurationMessage(cfg)}
		packs, err := s.store.StickerPacks(nil)
		if err != nil {
			return nil, err
		}
		var ops []*proto.SyncMessage_StickerPackOperation
		for _, p := range packs {
			if p.Installed {
				ops = append(ops, &proto.SyncMessage_StickerPackOperation{PackId: p.ID, PackKey: p.Key, Type: proto.SyncMessage_StickerPackOperation_INSTALL.Enum()})
			}
		}
		if len(ops) > 0 {
			replies = append(replies, &proto.SyncMessage{StickerPackOperation: ops})
		}
		return replies, nil
	case proto.SyncMessage_Request_KEYS:
		acct, err := s.store.LoadAccount()
		if err != nil {
			return nil, err
		}
		if acct == nil || acct.ACI != s.localACI || acct.DeviceID != 1 || len(acct.MasterKey) != 32 {
			return nil, fmt.Errorf("primary storage keys unavailable")
		}
		keys := &proto.SyncMessage_Keys{MediaRootBackupKey: acct.MediaRootBackupKey}
		if acct.AccountEntropyPool != "" {
			keys.AccountEntropyPool = &acct.AccountEntropyPool
		} else {
			keys.Master = acct.MasterKey
		}
		return []*proto.SyncMessage{{Keys: keys}}, nil
	default:
		return nil, nil
	}
}
