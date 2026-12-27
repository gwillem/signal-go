package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/proto"
)

func uuidString(raw []byte, legacy string) string {
	if id, err := uuid.FromBytes(raw); err == nil {
		return id.String()
	}
	return legacy
}

func attachmentObject(f *proto.AttachmentPointer) object {
	return object{"contentType": f.GetContentType(), "filename": f.GetFileName(), "size": f.GetSize(), "id": attachmentID(f), "width": f.GetWidth(), "height": f.GetHeight(), "caption": f.GetCaption(), "uploadTimestamp": f.GetUploadTimestamp(), "isVoiceNote": f.GetFlags()&1 != 0, "blurHash": nullable(f.GetBlurHash())}
}

func envelope(c *client.Client, m client.Message) object {
	when := m.Timestamp.UnixMilli()
	e := object{"source": identifier(m.SenderNumber, m.Sender), "sourceNumber": nullable(m.SenderNumber), "sourceUuid": m.Sender, "sourceName": nullable(m.SenderName), "sourceDevice": m.Device, "timestamp": when}
	e["serverReceivedTimestamp"], e["serverDeliveredTimestamp"], e["isUnidentifiedSender"] = m.ServerReceivedTimestamp, m.ServerDeliveredTimestamp, m.UnidentifiedSender
	switch {
	case m.ContactsSync:
		e["syncMessage"] = object{"type": "CONTACTS_SYNC"}
	case len(m.SyncRead) > 0:
		reads := []object{}
		for _, r := range m.SyncRead {
			item := object{"timestamp": r.GetTimestamp()}
			addAddress(c, item, "sender", uuidString(r.SenderAciBinary, r.GetSenderAci()))
			reads = append(reads, item)
		}
		e["syncMessage"] = object{"readMessages": reads}
	case m.SyncBlocked != nil:
		numbers, groups := []string{}, []string{}
		for id := range m.SyncBlocked {
			if len(id) == 64 {
				groups = append(groups, groupBase64(id))
			} else {
				numbers = append(numbers, identifier(c.LookupNumber(id), id))
			}
		}
		sort.Strings(numbers)
		sort.Strings(groups)
		e["syncMessage"] = object{"blockedNumbers": numbers, "blockedGroupIds": groups}
	case m.Receipt != nil:
		if m.ReceiptWhen != 0 {
			when = int64(m.ReceiptWhen)
		}
		r := m.Receipt.GetType()
		e["receiptMessage"] = object{"when": when, "timestamps": m.Receipt.Timestamp, "isDelivery": r == proto.ReceiptMessage_DELIVERY, "isRead": r == proto.ReceiptMessage_READ, "isViewed": r == proto.ReceiptMessage_VIEWED}
	case m.Typing != nil:
		t := object{"action": m.Typing.GetAction().String(), "timestamp": m.Typing.GetTimestamp()}
		if len(m.Typing.GroupId) > 0 {
			t["groupId"] = groupBase64(hex.EncodeToString(m.Typing.GroupId))
		}
		e["typingMessage"] = t
	case m.Story != nil:
		story := object{"allowsReplies": m.Story.GetAllowsReplies()}
		if m.GroupID != "" {
			story["groupId"] = groupBase64(m.GroupID)
		}
		if file := m.Story.GetFileAttachment(); file != nil {
			story["fileAttachment"] = attachmentObject(file)
		}
		if text := m.Story.GetTextAttachment(); text != nil {
			story["textAttachment"] = object{"text": text.GetText()}
		}
		if m.IsSync {
			story["destinationUuid"] = nullable(m.SyncTo)
			story["destinationNumber"] = nullable(c.LookupNumber(m.SyncTo))
			e["syncMessage"] = object{"sentStoryMessage": story}
		} else {
			e["storyMessage"] = story
		}
	default:
		dm := m.Data
		data := object{"timestamp": when, "message": nullable(m.Body), "expiresInSeconds": dm.GetExpireTimer(), "viewOnce": dm.GetIsViewOnce()}
		addRanges(c, data, dm.GetBodyRanges())
		addDataFields(c, data, dm)
		if m.GroupID != "" {
			kind := "DELIVER"
			if len(dm.GetGroupV2().GetGroupChange()) > 0 {
				kind = "UPDATE"
			}
			data["groupInfo"] = object{"groupId": groupBase64(m.GroupID), "groupName": m.GroupName, "type": kind, "revision": dm.GetGroupV2().GetRevision()}
		}
		if story := dm.GetStoryContext(); story != nil {
			aci := uuidString(story.AuthorAciBinary, story.GetAuthorAci())
			data["storyContext"] = object{"authorNumber": nullable(c.LookupNumber(aci)), "authorUuid": aci, "sentTimestamp": story.GetSentTimestamp()}
		}
		if sticker := dm.GetSticker(); sticker != nil {
			data["sticker"] = object{"packId": hex.EncodeToString(sticker.PackId), "stickerId": sticker.GetStickerId()}
		}
		if r := dm.GetReaction(); r != nil {
			aci := uuidString(r.TargetAuthorAciBinary, r.GetTargetAuthorAci())
			data["reaction"] = object{"emoji": r.GetEmoji(), "targetAuthor": identifier(c.LookupNumber(aci), aci), "targetAuthorNumber": nullable(c.LookupNumber(aci)), "targetAuthorUuid": aci, "targetSentTimestamp": r.GetTargetSentTimestamp(), "isRemove": r.GetRemove()}
		}
		if del := dm.GetDelete(); del != nil {
			data["remoteDelete"] = object{"timestamp": del.GetTargetSentTimestamp(), "targetTimestamp": del.GetTargetSentTimestamp()}
		}
		if q := dm.GetQuote(); q != nil {
			data["quote"] = object{"id": q.GetId(), "authorUuid": uuidString(q.AuthorAciBinary, q.GetAuthorAci()), "text": q.GetText()}
			quote := data["quote"].(object)
			addAddress(c, quote, "author", uuidString(q.AuthorAciBinary, q.GetAuthorAci()))
			if len(q.GroupId) > 0 {
				quote["groupId"] = groupBase64(hex.EncodeToString(q.GroupId))
			}
			if len(q.Attachments) > 0 {
				files := []object{}
				for _, item := range q.Attachments {
					f := object{"contentType": item.GetContentType(), "filename": item.GetFileName()}
					if item.Thumbnail != nil {
						f["thumbnail"] = attachmentObject(item.Thumbnail)
					}
					files = append(files, f)
				}
				quote["attachments"] = files
			}
			addRanges(c, quote, q.BodyRanges)
		}
		if poll := dm.GetPollCreate(); poll != nil {
			data["pollCreate"] = object{"question": poll.GetQuestion(), "allowMultiple": poll.GetAllowMultiple(), "options": poll.Options}
		}
		if vote := dm.GetPollVote(); vote != nil {
			data["pollVote"] = object{"targetSentTimestamp": vote.GetTargetSentTimestamp(), "optionIndexes": vote.OptionIndexes, "voteCount": vote.GetVoteCount()}
			addAddress(c, data["pollVote"].(object), "author", uuidString(vote.TargetAuthorAciBinary, ""))
		}
		if end := dm.GetPollTerminate(); end != nil {
			data["pollTerminate"] = object{"targetSentTimestamp": end.GetTargetSentTimestamp()}
		}
		if len(dm.GetAttachments()) > 0 {
			var attachments []object
			for _, f := range dm.Attachments {
				attachments = append(attachments, attachmentObject(f))
			}
			data["attachments"] = attachments
		}
		switch {
		case m.IsSync:
			if m.EditTarget > 0 {
				data = object{"editMessage": object{"targetSentTimestamp": m.EditTarget, "dataMessage": data}}
			}
			data["destination"] = nullable(identifier(m.SyncToNumber, m.SyncTo))
			data["destinationNumber"] = nullable(m.SyncToNumber)
			data["destinationUuid"] = nullable(m.SyncTo)
			e["syncMessage"] = object{"sentMessage": data}
		case m.EditTarget > 0:
			e["editMessage"] = object{"targetSentTimestamp": m.EditTarget, "dataMessage": data}
		default:
			e["dataMessage"] = data
		}
	}
	return object{"account": identifier(c.Number(), c.ACI()), "envelope": e}
}

func eventResult(c *client.Client, m client.Message) result {
	var b strings.Builder
	fmt.Fprintf(&b, "Envelope from: %s (device: %d)\nTimestamp: %d\n", identifier(m.SenderNumber, m.Sender), m.Device, m.Timestamp.UnixMilli())
	if m.Body != "" {
		fmt.Fprintln(&b, "Body:", m.Body)
	}
	if m.GroupID != "" {
		fmt.Fprintln(&b, "Group id:", groupBase64(m.GroupID))
	}
	if m.Typing != nil {
		fmt.Fprintln(&b, "Typing:", m.Typing.GetAction())
	}
	if m.Receipt != nil {
		fmt.Fprintln(&b, "Receipt:", m.Receipt.GetType(), m.Receipt.Timestamp)
	}
	return result{envelope(c, m), b.String() + "\n"}
}

func processEvent(ctx context.Context, acc *account, p options, m client.Message) (result, error) {
	if m.Story != nil && p.yes("ignore-stories") {
		return result{}, nil
	}
	var warnings []error
	if file := m.Data.GetSticker().GetData(); file != nil && !p.yes("ignore-stickers") && !m.Data.GetIsViewOnce() {
		if err := acc.saveAttachment(ctx, file); err != nil {
			warnings = append(warnings, err)
		}
	}
	if !p.yes("ignore-attachments") && !m.Data.GetIsViewOnce() {
		files := append([]*proto.AttachmentPointer(nil), m.Data.GetAttachments()...)
		for _, q := range m.Data.GetQuote().GetAttachments() {
			if q.Thumbnail != nil {
				files = append(files, q.Thumbnail)
			}
		}
		if !p.yes("ignore-avatars") {
			for _, contact := range m.Data.GetContact() {
				if avatar := contact.GetAvatar().GetAvatar(); avatar != nil {
					files = append(files, avatar)
				}
			}
		}
		for _, preview := range m.Data.GetPreview() {
			if preview.Image != nil {
				files = append(files, preview.Image)
			}
		}
		if file := m.Story.GetFileAttachment(); file != nil {
			files = []*proto.AttachmentPointer{file}
		}
		for _, ptr := range files {
			if err := acc.saveAttachment(ctx, ptr); err != nil {
				warnings = append(warnings, err)
			}
		}
	}
	if p.yes("send-read-receipts") && m.Data != nil && !m.IsSync {
		acc.mu.Lock()
		_, err := send(ctx, acc.Client, "sendReceipt", options{"recipient": {m.Sender}, "target-timestamp": {fmt.Sprint(m.Timestamp.UnixMilli())}})
		acc.mu.Unlock()
		if err != nil {
			warnings = append(warnings, err)
		}
	}
	return eventResult(acc.Client, m), errors.Join(warnings...)
}

func (a *app) receive(ctx context.Context, p options, out, stderr io.Writer, asJSON bool) error {
	seconds, err := p.integer("timeout", 5)
	if err != nil {
		return err
	}
	max, err := p.integer("max-messages", -1)
	if err != nil {
		return err
	}
	acc, err := a.open(a.id)
	if err != nil {
		return err
	}
	if max == 0 {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var timer *time.Timer
	if seconds >= 0 {
		timer = time.AfterFunc(time.Duration(seconds)*time.Second, cancel)
		defer timer.Stop()
	}
	for m, err := range acc.ReceiveEvents(ctx) {
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			return err
		}
		if timer != nil {
			timer.Reset(time.Duration(seconds) * time.Second)
		}
		r, err := processEvent(ctx, acc, p, m)
		if err != nil {
			fmt.Fprintln(stderr, err)
		}
		if r.value == nil {
			continue
		}
		if err := r.write(out, asJSON); err != nil {
			return err
		}
		max--
		if max == 0 {
			break
		}
	}
	return nil
}
