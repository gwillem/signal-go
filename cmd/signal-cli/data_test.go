package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
)

func TestEventMetadata(t *testing.T) {
	c := client.NewClient()
	defer c.Close()
	secret := bytes.Repeat([]byte{93}, 32)
	id := uuid.MustParse(testACI)
	dm := &proto.DataMessage{
		ProfileKey: secret, Flags: pb.Uint32(uint32(proto.DataMessage_EXPIRATION_TIMER_UPDATE)),
		PinMessage: &proto.DataMessage_PinMessage{TargetAuthorAciBinary: id[:], TargetSentTimestamp: pb.Uint64(5)},
		Preview:    []*proto.Preview{{Title: pb.String("sample"), Image: &proto.AttachmentPointer{Key: secret}}},
		Contact:    []*proto.DataMessage_Contact{{Name: &proto.DataMessage_Contact_Name{GivenName: pb.String("Test")}, Avatar: &proto.DataMessage_Contact_Avatar{Avatar: &proto.AttachmentPointer{Key: secret}}}},
	}
	msg := client.Message{Timestamp: time.UnixMilli(17), UnidentifiedSender: true, ServerReceivedTimestamp: 18, ServerDeliveredTimestamp: 19, Data: dm}
	event := envelope(c, msg)
	raw, err := json.Marshal(event)
	if err != nil || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(secret))) {
		t.Fatal("sensitive data in receive event", err)
	}
	e := event["envelope"].(object)
	d := e["dataMessage"].(object)
	if e["serverDeliveredTimestamp"] != uint64(19) || e["isUnidentifiedSender"] != true || d["isExpirationUpdate"] != true || d["hasProfileKey"] != true || d["pinMessage"].(object)["targetAuthorUuid"] != testACI || d["contacts"] == nil || d["previews"] == nil {
		t.Fatal("incomplete event")
	}
	msg.IsSync = true
	msg.EditTarget = 8
	sent := envelope(c, msg)["envelope"].(object)["syncMessage"].(object)["sentMessage"].(object)
	if sent["editMessage"].(object)["targetSentTimestamp"] != uint64(8) {
		t.Fatal("missing edit target")
	}
	msg.SyncRead = []*proto.SyncMessage_Read{{SenderAciBinary: id[:], Timestamp: pb.Uint64(5)}}
	reads := envelope(c, msg)["envelope"].(object)["syncMessage"].(object)["readMessages"].([]object)
	if reads[0]["senderUuid"] != testACI || reads[0]["timestamp"] != uint64(5) {
		t.Fatal("missing read details")
	}
}
