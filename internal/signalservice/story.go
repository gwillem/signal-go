package signalservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func setStoryRecipients(sent *proto.SyncMessage_Sent, targets []string, distribution string) {
	for _, id := range targets {
		aci, err := uuid.Parse(id)
		if err != nil {
			continue
		}
		sent.StoryMessageRecipients = append(sent.StoryMessageRecipients, &proto.SyncMessage_Sent_StoryMessageRecipient{
			DestinationServiceIdBinary: aci[:], DestinationServiceId: &id, DistributionListIds: []string{distribution}, IsAllowedToReply: sent.StoryMessage.AllowsReplies,
		})
	}
}

// Local contact rows also contain strangers from group profiles. Require a
// matching active address book entry and the latest story visibility settings.
func eligibleStoryContacts(self string, local []store.Contact, blocked store.BlockList, records []*proto.ContactRecord) []string {
	contacts := map[string]store.Contact{}
	for _, c := range local {
		if !c.Hidden && c.ACI != "" && c.ACI != self && !blocked.Contains(c.ACI, c.Number) {
			contacts[c.ACI] = c
		}
	}
	var ids []string
	denied := map[string]bool{}
	for _, record := range records {
		id := serviceID(record.AciBinary, record.Aci)
		c, ok := contacts[id]
		if !ok {
			continue
		}
		if record.Hidden || record.HideStory || record.Blocked || record.UnregisteredAtTimestamp != 0 || blocked.Contains(record.E164) {
			denied[id] = true
			continue
		}
		if !record.Whitelisted && strings.TrimSpace(record.SystemGivenName+record.SystemFamilyName+record.SystemNickname) == "" {
			continue
		}
		if c.Name == "" && c.Number == "" {
			continue
		}
		if _, err := uuid.Parse(id); err == nil {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return slices.DeleteFunc(slices.Compact(ids), func(id string) bool { return denied[id] })
}

func (s *Service) storyAudience(ctx context.Context, acct *store.Account) ([]string, error) {
	local, err := s.store.ListContacts()
	if err != nil {
		return nil, err
	}
	blocked, err := s.store.BlockList()
	if err != nil {
		return nil, err
	}
	if len(acct.MasterKey) != 32 {
		return nil, errors.New("sync account keys before sending a personal story")
	}
	key, err := signalcrypto.DeriveStorageKey(acct.MasterKey)
	if err != nil {
		return nil, err
	}
	auth, err := s.getStorageAuth(ctx)
	if err != nil {
		return nil, err
	}
	manifest, err := s.getStorageManifest(ctx, auth, key)
	if err != nil {
		return nil, err
	}
	var ids [][]byte
	for _, id := range manifest.Identifiers {
		if id.Type == proto.ManifestRecord_Identifier_CONTACT {
			ids = append(ids, id.Raw)
		}
	}
	var records []*proto.ContactRecord
	for batch := range slices.Chunk(ids, 100) {
		items, err := s.readStorageItems(ctx, auth, batch)
		if err != nil {
			return nil, err
		}
		for _, item := range items {
			record, err := decryptStorageRecord(key, signalcrypto.RecordIkm(manifest.RecordIkm), item)
			if err != nil {
				return nil, err
			}
			if c := record.GetContact(); c != nil {
				records = append(records, c)
			}
		}
	}
	targets := eligibleStoryContacts(s.localACI, local, blocked, records)
	if len(targets) == 0 {
		return nil, errors.New("no eligible contacts for story delivery")
	}
	return targets, nil
}

func (s *Service) SendStory(ctx context.Context, group string, file *proto.AttachmentPointer, replies bool, ts uint64) ([]string, error) {
	if ts == 0 || (!strings.HasPrefix(file.GetContentType(), "image/") && !strings.HasPrefix(file.GetContentType(), "video/")) {
		return nil, errors.New("story requires a timestamp and image or video")
	}
	story := &proto.StoryMessage{AllowsReplies: &replies, Attachment: &proto.StoryMessage_FileAttachment{FileAttachment: file}}
	msg := &proto.Content{StoryMessage: story}
	if group != "" {
		return nil, s.groupSender.sendGroupContent(ctx, group, msg, ts)
	}
	acct, err := s.store.LoadAccount()
	if err != nil {
		return nil, err
	}
	if acct == nil || len(acct.ProfileKey) != 32 {
		return nil, errors.New("story requires a profile key")
	}
	targets, err := s.storyAudience(ctx, acct)
	if err != nil {
		return nil, err
	}
	story.ProfileKey = acct.ProfileKey
	data, err := pb.Marshal(msg)
	if err != nil {
		return nil, err
	}
	raw, err := s.GetSenderCertificate(ctx)
	if err != nil {
		return nil, err
	}
	cert, err := libsignal.DeserializeSenderCertificate(raw)
	if err != nil {
		return nil, err
	}
	defer cert.Destroy()
	snd := *s.sender
	snd.story, snd.implicit, snd.nonUrgent = true, true, true
	var successes []string
	var failures []error
	for _, target := range targets {
		if err = snd.sendSealedEncryptedWithTimestamp(ctx, target, data, cert, nil, ts); err != nil {
			failures = append(failures, fmt.Errorf("story delivery failed: %w", err))
			continue
		}
		successes = append(successes, target)
	}
	if len(successes) > 0 {
		sync := *s.groupSender
		sync.storyDistribution = uuid.Nil.String()
		if err = sync.sendGroupSyncMessage(ctx, msg, ts, successes); err != nil {
			failures = append(failures, err)
		}
	}
	return successes, errors.Join(failures...)
}
