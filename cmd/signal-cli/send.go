package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalservice"
	pb "google.golang.org/protobuf/proto"
)

func positive(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 63)
	if err != nil || v == 0 {
		return 0, fmt.Errorf("expected a positive integer, got %q", s)
	}
	return v, nil
}

func makeContent(cmd string, p options, resolve func(string) (string, error)) (*proto.Content, error) {
	dm := &proto.DataMessage{}
	content := &proto.Content{DataMessage: dm}
	author := func(k string) ([]byte, error) {
		if !p.has(k) {
			return nil, fmt.Errorf("--%s required", k)
		}
		id, err := resolve(p.get(k))
		if err != nil {
			return nil, err
		}
		u, err := uuid.Parse(id)
		if err != nil {
			return nil, fmt.Errorf("author must resolve to an ACI")
		}
		return u[:], nil
	}
	switch cmd {
	case "send":
		if p.get("message") == "" && !p.has("attachment") && !p.has("sticker") && !p.has("quote-timestamp") {
			return nil, errors.New("message required")
		}
		if p.has("message") {
			dm.Body = pb.String(p.get("message"))
		}
		ranges, err := bodyRanges(dm.GetBody(), p, "", resolve)
		if err != nil {
			return nil, err
		}
		dm.BodyRanges = ranges
		if p.has("mention") || p.has("quote-mention") {
			dm.RequiredProtocolVersion = pb.Uint32(uint32(proto.DataMessage_MENTIONS))
		}
		if p.has("edit-timestamp") {
			target, err := positive(p.get("edit-timestamp"))
			if err != nil {
				return nil, err
			}
			content = &proto.Content{EditMessage: &proto.EditMessage{TargetSentTimestamp: &target, DataMessage: dm}}
		}
		if p.has("quote-attachment") || p.has("quote-group-id") || p.has("quote-timestamp") || p.has("quote-author") || p.has("quote-message") || p.has("quote-mention") || p.has("quote-text-style") {
			ts, err := positive(p.get("quote-timestamp"))
			if err != nil {
				return nil, err
			}
			aci, err := author("quote-author")
			if err != nil {
				return nil, err
			}
			quoted, err := bodyRanges(p.get("quote-message"), p, "quote-", resolve)
			if err != nil {
				return nil, err
			}
			dm.Quote = &proto.DataMessage_Quote{BodyRanges: quoted, Id: &ts, AuthorAciBinary: aci, Text: pb.String(p.get("quote-message"))}
		}
		if p.has("quote-group-id") {
			group, err := base64.StdEncoding.DecodeString(p.get("quote-group-id"))
			if err != nil || len(group) != 32 {
				return nil, errors.New("invalid quote group")
			}
			dm.Quote.GroupId = group
		}
		if p.has("story-author") || p.has("story-timestamp") {
			id, err := author("story-author")
			if err != nil {
				return nil, err
			}
			ts, err := positive(p.get("story-timestamp"))
			if err != nil {
				return nil, err
			}
			dm.StoryContext = &proto.DataMessage_StoryContext{AuthorAciBinary: id, SentTimestamp: &ts}
		}
		if p.has("preview-image") || p.has("preview-url") || p.has("preview-title") || p.has("preview-description") {
			if p.get("preview-url") == "" || p.get("preview-title") == "" {
				return nil, errors.New("preview URL and title required")
			}
			dm.Preview = []*proto.Preview{{Url: pb.String(p.get("preview-url")), Title: pb.String(p.get("preview-title")), Description: pb.String(p.get("preview-description"))}}
		}
	case "sendTyping":
		action := proto.TypingMessage_STARTED
		if p.yes("stop") {
			action = proto.TypingMessage_STOPPED
		}
		return &proto.Content{TypingMessage: &proto.TypingMessage{Action: &action}}, nil
	case "sendReceipt":
		kind := proto.ReceiptMessage_READ
		switch p.get("type") {
		case "", "read":
		case "viewed":
			kind = proto.ReceiptMessage_VIEWED
		default:
			return nil, errors.New("invalid receipt type")
		}
		r := &proto.ReceiptMessage{Type: &kind}
		for _, s := range p["target-timestamp"] {
			ts, err := positive(s)
			if err != nil {
				return nil, err
			}
			r.Timestamp = append(r.Timestamp, ts)
		}
		if len(r.Timestamp) == 0 {
			return nil, errors.New("target timestamp required")
		}
		return &proto.Content{ReceiptMessage: r}, nil
	case "sendReaction", "remoteDelete", "sendPinMessage", "sendUnpinMessage", "sendAdminDelete":
		target, err := positive(p.get("target-timestamp"))
		if err != nil {
			return nil, err
		}
		if cmd == "remoteDelete" {
			dm.Delete = &proto.DataMessage_Delete{TargetSentTimestamp: &target}
			break
		}
		aci, err := author("target-author")
		if err != nil {
			return nil, err
		}
		if p.yes("story") {
			dm.StoryContext = &proto.DataMessage_StoryContext{AuthorAciBinary: aci, SentTimestamp: &target}
		}
		switch cmd {
		case "sendReaction":
			if p.get("emoji") == "" {
				return nil, errors.New("emoji required")
			}
			dm.RequiredProtocolVersion = pb.Uint32(uint32(proto.DataMessage_REACTIONS))
			dm.Reaction = &proto.DataMessage_Reaction{TargetAuthorAciBinary: aci, TargetSentTimestamp: &target, Emoji: pb.String(p.get("emoji")), Remove: pb.Bool(p.yes("remove"))}
		case "sendPinMessage":
			d, err := p.integer("pin-duration", -1)
			if err != nil || d < -1 || d == 0 || d > math.MaxUint32 {
				return nil, errors.New("invalid pin duration")
			}
			pin := &proto.DataMessage_PinMessage{TargetAuthorAciBinary: aci, TargetSentTimestamp: &target}
			if d == -1 {
				pin.PinDuration = &proto.DataMessage_PinMessage_PinDurationForever{PinDurationForever: true}
			} else {
				pin.PinDuration = &proto.DataMessage_PinMessage_PinDurationSeconds{PinDurationSeconds: uint32(d)}
			}
			dm.PinMessage = pin
		case "sendUnpinMessage":
			dm.UnpinMessage = &proto.DataMessage_UnpinMessage{TargetAuthorAciBinary: aci, TargetSentTimestamp: &target}
		case "sendAdminDelete":
			dm.AdminDelete = &proto.DataMessage_AdminDelete{TargetAuthorAciBinary: aci, TargetSentTimestamp: &target}
		}
	case "sendPollCreate":
		if p.get("question") == "" || len(p["option"]) < 2 || len(p["option"]) > 10 {
			return nil, errors.New("poll needs a question and 2–10 options")
		}
		dm.RequiredProtocolVersion = pb.Uint32(uint32(proto.DataMessage_POLLS))
		dm.PollCreate = &proto.DataMessage_PollCreate{Question: pb.String(p.get("question")), AllowMultiple: pb.Bool(!p.yes("no-multi")), Options: p["option"]}
	case "sendPollVote", "sendPollTerminate":
		ts, err := positive(p.get("poll-timestamp"))
		if err != nil {
			return nil, err
		}
		if cmd == "sendPollTerminate" {
			dm.PollTerminate = &proto.DataMessage_PollTerminate{TargetSentTimestamp: &ts}
			break
		}
		aci, err := author("poll-author")
		if err != nil {
			return nil, err
		}
		n, err := positive(p.get("vote-count"))
		if err != nil || n > math.MaxUint32 {
			return nil, errors.New("invalid vote count")
		}
		vote := &proto.DataMessage_PollVote{TargetAuthorAciBinary: aci, TargetSentTimestamp: &ts, VoteCount: pb.Uint32(uint32(n))}
		for _, v := range p["option"] {
			i, err := strconv.ParseUint(v, 10, 32)
			if err != nil || i >= 10 {
				return nil, errors.New("invalid poll index")
			}
			vote.OptionIndexes = append(vote.OptionIndexes, uint32(i))
		}
		dm.PollVote = vote
	case "sendPaymentNotification":
		receipt, err := base64.StdEncoding.DecodeString(p.get("receipt"))
		if err != nil || len(receipt) == 0 {
			return nil, errors.New("expected base64 receipt")
		}
		tx := &proto.DataMessage_Payment_Notification_MobileCoin_{MobileCoin: &proto.DataMessage_Payment_Notification_MobileCoin{Receipt: receipt}}
		dm.Payment = &proto.DataMessage_Payment{Item: &proto.DataMessage_Payment_Notification_{Notification: &proto.DataMessage_Payment_Notification{Transaction: tx, Note: pb.String(p.get("note"))}}}
		dm.RequiredProtocolVersion = pb.Uint32(uint32(proto.DataMessage_PAYMENTS))
	case "sendMessageRequestResponse":
		kind := proto.SyncMessage_MessageRequestResponse_ACCEPT
		switch p.get("type") {
		case "accept":
		case "delete":
			kind = proto.SyncMessage_MessageRequestResponse_DELETE
		default:
			return nil, errors.New("expected accept or delete")
		}
		req := &proto.SyncMessage_MessageRequestResponse{Type: &kind}
		if p.has("group-id") {
			if p.has("recipient") {
				return nil, errors.New("choose one thread")
			}
			var err error
			req.GroupId, err = base64.StdEncoding.DecodeString(p.get("group-id"))
			if err != nil || len(req.GroupId) != 32 {
				return nil, errors.New("invalid group ID")
			}
		} else {
			if len(p["recipient"]) != 1 {
				return nil, errors.New("choose one recipient")
			}
			aci, err := author("recipient")
			if err != nil {
				return nil, err
			}
			req.ThreadAciBinary = aci
		}
		return &proto.Content{SyncMessage: &proto.SyncMessage{MessageRequestResponse: req}}, nil
	default:
		return nil, fmt.Errorf("unknown command %q", cmd)
	}
	return content, nil
}

func send(ctx context.Context, c *client.Client, cmd string, p options) (result, error) {
	timestamp := uint64(time.Now().UnixMilli())
	if p.has("timestamp") {
		var err error
		timestamp, err = positive(p.get("timestamp"))
		if err != nil {
			return result{}, err
		}
	}
	resolve := func(s string) (string, error) {
		if s == c.Number() {
			return c.ACI(), nil
		}
		return c.ResolveRecipient(ctx, s)
	}
	if cmd == "send" && p.yes("end-session") {
		if p.has("timestamp") || p.has("group-id") || p.yes("note-to-self") {
			return result{}, errors.New("end-session requires direct recipients and no timestamp")
		}
		for _, user := range p["username"] {
			p["recipient"] = append(p["recipient"], usernameTarget(user))
		}
		for _, recipient := range p["recipient"] {
			if err := c.EndSession(ctx, recipient); err != nil {
				return result{}, err
			}
		}
		return empty(), nil
	}
	if p.has("timestamp") && (timestamp >= uint64(time.Now().UnixMilli()) || p.has("edit-timestamp")) {
		return result{}, errors.New("timestamp must be in the past and cannot be used with an edit")
	}
	if cmd == "sendMessageRequestResponse" {
		for _, user := range p["username"] {
			p["recipient"] = append(p["recipient"], usernameTarget(user))
		}
		var messages []*proto.Content
		for _, key := range []string{"recipient", "group-id"} {
			for _, target := range p[key] {
				msg, err := makeContent(cmd, options{"type": p["type"], key: {target}}, resolve)
				if err != nil {
					return result{}, err
				}
				messages = append(messages, msg)
			}
		}
		for i, msg := range messages {
			if err := c.SendContent(ctx, c.ACI(), false, msg, timestamp+uint64(i), false, true); err != nil {
				return result{}, err
			}
		}
		return empty(), nil
	}
	msg, err := makeContent(cmd, p, resolve)
	if err != nil {
		return result{}, err
	}
	if msg.SyncMessage != nil {
		return empty(), c.SendContent(ctx, c.ACI(), false, msg, timestamp, false, true)
	}
	type destination struct{ id, number, group string }
	var targets []destination
	for _, g := range p["group-id"] {
		id, err := groupHex(g)
		if err != nil {
			return result{}, err
		}
		targets = append(targets, destination{id: id, group: g})
	}
	for _, user := range p["username"] {
		id, err := resolve(usernameTarget(user))
		if err != nil {
			return result{}, err
		}
		targets = append(targets, destination{id: id})
	}
	for _, r := range p["recipient"] {
		id, err := resolve(r)
		if err != nil {
			return result{}, err
		}
		number := c.LookupNumber(id)
		if strings.HasPrefix(r, "+") {
			number = r
		}
		targets = append(targets, destination{id: id, number: number})
	}
	if p.yes("note-to-self") {
		targets = append(targets, destination{id: c.ACI(), number: c.Number()})
	}
	if len(targets) == 0 {
		return result{}, errors.New("no targets")
	}
	if err := attach(ctx, c, msg, p); err != nil {
		return result{}, err
	}
	var rows []object
	var failures []error
	for _, t := range targets {
		row := object{"type": "SUCCESS"}
		if t.group != "" {
			row["groupId"] = t.group
		} else {
			row["recipientAddress"] = address(t.number, t.id)
		}
		err := c.SendContent(ctx, t.id, t.group != "", msg, timestamp, p.yes("notify-self"), p.yes("no-urgent"))
		if err != nil {
			setSendFailure(row, err)
			failures = append(failures, fmt.Errorf("send to %s: %w", t.id, err))
		}
		rows = append(rows, row)
	}
	return result{object{"timestamp": timestamp, "results": rows}, fmt.Sprintln(timestamp)}, errors.Join(failures...)
}

func usernameTarget(user string) string {
	if strings.HasPrefix(user, "https://signal.me/#eu/") || strings.HasPrefix(user, "u:") {
		return user
	}
	return "u:" + user
}

func setSendFailure(row object, err error) {
	var limit *signalservice.RateLimitError
	var ffi *libsignal.Error
	switch {
	case errors.Is(err, signalservice.ErrUnregistered):
		row["type"] = "UNREGISTERED_FAILURE"
	case errors.As(err, &limit):
		row["type"] = "RATE_LIMIT_FAILURE"
		if limit.Token != "" {
			row["token"] = limit.Token
		}
		if limit.RetryAfterSeconds != nil {
			row["retryAfterSeconds"] = *limit.RetryAfterSeconds
		}
	case errors.As(err, &ffi) && ffi.Code == libsignal.ErrorInvalidSignature:
		row["type"] = "INVALID_PRE_KEY_FAILURE"
	default:
		switch exitCode(err) {
		case 4:
			row["type"] = "IDENTITY_FAILURE"
		case 5:
			row["type"] = "RATE_LIMIT_FAILURE"
		default:
			row["type"] = "NETWORK_FAILURE"
		}
	}
}
