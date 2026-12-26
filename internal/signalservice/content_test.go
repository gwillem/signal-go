package signalservice

import (
	"context"
	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
	"testing"
)

func TestEditAndTranscriptUseSameTimestamp(t *testing.T) {
	msg := &proto.Content{EditMessage: &proto.EditMessage{TargetSentTimestamp: pb.Uint64(99), DataMessage: &proto.DataMessage{Body: pb.String("edited")}}}
	prepareData(dataMessage(msg), 123, []byte("profile"))
	sent := sentTranscript(msg, 123)
	if sent.Message != nil || sent.GetEditMessage().GetTargetSentTimestamp() != 99 || sent.EditMessage.DataMessage.GetTimestamp() != sent.GetTimestamp() {
		t.Fatal("incorrect edit transcript")
	}
}
func TestGroupFallbackEnvelopeTimestamp(t *testing.T) {
	const want = 12345
	called := false
	gs := GroupSender{sendSealedHTTPMsg: func(_ context.Context, _ string, m *outgoingMessageList, _ []byte) error {
		called = true
		if m.Timestamp != want {
			t.Errorf("timestamp %d", m.Timestamp)
		}
		return nil
	}}
	if err := gs.trySendGroupSealed(context.Background(), "recipient", nil, nil, nil, nil, nil, want); err != nil || !called {
		t.Fatal(err)
	}
}
