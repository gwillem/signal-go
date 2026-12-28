package signal

import (
	"context"
	"errors"

	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
)

// Poll describes a poll to send.
type Poll struct {
	Question string
	// Options needs 2 to 10 entries. Signal-Android drops polls with an option
	// over 100 characters or a question over 200.
	Options       []string
	AllowMultiple bool
}

// SendPoll sends a poll to a recipient or, with group set, to a hex group ID.
// Votes arrive through ReceiveEvents as Data.GetPollVote() and refer to the
// given timestamp, in milliseconds since the Unix epoch.
func (c *Client) SendPoll(ctx context.Context, target string, group bool, poll Poll, timestamp uint64) error {
	if poll.Question == "" || len(poll.Options) < 2 || len(poll.Options) > 10 {
		return errors.New("poll needs a question and 2 to 10 options")
	}
	for _, o := range poll.Options {
		if o == "" {
			return errors.New("poll option is empty")
		}
	}
	return c.SendContent(ctx, target, group, pollContent(poll), timestamp, false, false)
}

// TerminatePoll closes a poll that this account sent at the given timestamp.
func (c *Client) TerminatePoll(ctx context.Context, target string, group bool, pollTimestamp, timestamp uint64) error {
	return c.SendContent(ctx, target, group, &proto.Content{DataMessage: &proto.DataMessage{
		PollTerminate: &proto.DataMessage_PollTerminate{TargetSentTimestamp: &pollTimestamp},
	}}, timestamp, false, false)
}

func pollContent(poll Poll) *proto.Content {
	return &proto.Content{DataMessage: &proto.DataMessage{
		RequiredProtocolVersion: pb.Uint32(uint32(proto.DataMessage_POLLS)),
		PollCreate: &proto.DataMessage_PollCreate{
			Question:      &poll.Question,
			Options:       poll.Options,
			AllowMultiple: &poll.AllowMultiple,
		},
	}}
}
