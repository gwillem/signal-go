package signalservice

import (
	"context"
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
)

func TestSendRetryReceipt(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	priv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Destroy()
	if err := st.SetIdentity(priv, 1); err != nil {
		t.Fatal(err)
	}

	// Generate recipient identity and establish a session.
	bobPriv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobPriv.Destroy()

	preKeyResp := makeTestPreKeys(t, bobPriv, 1, 1)

	bobAddr, err := libsignal.NewAddress("sender-aci", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer bobAddr.Destroy()

	bundle, err := buildPreKeyBundle(preKeyResp.IdentityKey, preKeyResp.Devices[0])
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Destroy()

	if err := libsignal.ProcessPreKeyBundle(bundle, bobAddr, testAddress(t, "alice-aci", 1), st, st, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Encrypt a message to create realistic ciphertext for the DEM.
	ct, err := libsignal.Encrypt([]byte("hello"), bobAddr, testAddress(t, "alice-aci", 1), st, st, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer ct.Destroy()

	ctBytes, err := ct.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	msgType, err := ct.Type()
	if err != nil {
		t.Fatal(err)
	}

	// Wire up Sender with callback to capture the outgoing message.
	var receivedMsg *outgoingMessageList

	snd := newTestSender(t, st, "me", 1)
	snd.sendHTTPMessage = func(_ context.Context, _ string, msg *outgoingMessageList) error {
		receivedMsg = msg
		return nil
	}

	var timestamp uint64 = 1700000000000
	err = snd.sendRetryReceipt(context.Background(), "sender-aci", 1, ctBytes, msgType, timestamp)
	if err != nil {
		t.Fatal(err)
	}

	if receivedMsg == nil {
		t.Fatal("expected message to be sent")
	}
	if receivedMsg.Destination != "sender-aci" {
		t.Errorf("destination: got %q", receivedMsg.Destination)
	}
	if len(receivedMsg.Messages) != 1 {
		t.Fatalf("messages: got %d", len(receivedMsg.Messages))
	}
	// The peer must be able to read it without a working session.
	msg := receivedMsg.Messages[0]
	if msg.Type != proto.Envelope_PLAINTEXT_CONTENT || msg.DestinationRegistrationID == 0 {
		t.Errorf("type %v, registration ID %d", msg.Type, msg.DestinationRegistrationID)
	}
	raw, err := base64.StdEncoding.DecodeString(msg.Content)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := libsignal.DeserializePlaintextContent(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Destroy()
	body, err := pc.Body()
	if err != nil {
		t.Fatal(err)
	}
	dem, err := libsignal.ExtractDecryptionErrorFromContent(body)
	if err != nil {
		t.Fatal(err)
	}
	defer dem.Destroy()
	if ts, err := dem.Timestamp(); err != nil || ts != timestamp {
		t.Fatal("timestamp", ts, err)
	}
}

func TestHandleRetryReceipt(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	myPriv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer myPriv.Destroy()
	if err := st.SetIdentity(myPriv, 1); err != nil {
		t.Fatal(err)
	}

	// Generate requester identity and establish a session.
	requesterPriv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer requesterPriv.Destroy()

	preKeyResp := makeTestPreKeys(t, requesterPriv, 1, 1)

	requesterAddr, err := libsignal.NewAddress("requester-aci", 1)
	if err != nil {
		t.Fatal(err)
	}
	defer requesterAddr.Destroy()

	bundle, err := buildPreKeyBundle(preKeyResp.IdentityKey, preKeyResp.Devices[0])
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Destroy()

	if err := libsignal.ProcessPreKeyBundle(bundle, requesterAddr, testAddress(t, "alice-aci", 1), st, st, time.Now()); err != nil {
		t.Fatal(err)
	}

	// Verify session exists.
	session, err := st.LoadSession(requesterAddr)
	if err != nil {
		t.Fatal(err)
	}
	if session == nil {
		t.Fatal("expected session to exist before HandleRetryReceipt")
	}
	session.Destroy()

	// Wire up Sender with callbacks.
	var nullMsgReceived bool

	snd := newTestSender(t, st, "me", 1)
	snd.getPreKeys = func(_ context.Context, _ string, deviceID int) (*PreKeyResponse, error) {
		resp := makeTestPreKeys(t, requesterPriv, deviceID, 1)
		return &resp, nil
	}
	snd.sendHTTPMessage = func(_ context.Context, _ string, _ *outgoingMessageList) error {
		nullMsgReceived = true
		return nil
	}

	svc := Service{store: st, sender: snd}
	other, err := requesterPriv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	if err = svc.handleRetryReceipt(t.Context(), "requester-aci", 1, 100, other); err != nil || nullMsgReceived {
		t.Fatal("mismatched receipt reset the session", err)
	}
	ciphertext, err := libsignal.Encrypt([]byte("test"), requesterAddr, testAddress(t, "alice-aci", 1), st, st, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer ciphertext.Destroy()
	raw, err := ciphertext.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	kind, err := ciphertext.Type()
	if err != nil {
		t.Fatal(err)
	}
	dem, err := libsignal.NewDecryptionErrorMessage(raw, kind, 101, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer dem.Destroy()
	receiver := newTestReceiver(t, newMockDataStore(), st, "")
	receiver.handleRetryReceipt = svc.handleRetryReceipt
	receiver.localDeviceID = 2
	if _, err = receiver.processRetryReceipt(t.Context(), dem, "requester-aci", 1); err != nil || nullMsgReceived {
		t.Fatal("wrong device reset the session", err)
	}
	receiver.localDeviceID = 1
	_, err = receiver.processRetryReceipt(t.Context(), dem, "requester-aci", 1)
	if err != nil {
		t.Fatal(err)
	}

	// Verify session was re-established.
	session, err = st.LoadSession(requesterAddr)
	if err != nil {
		t.Fatal(err)
	}
	if session != nil {
		session.Destroy()
	}

	if !nullMsgReceived {
		t.Error("expected null message to be sent")
	}
	// A logged direct message should be resent with the original timestamp
	// even when a newer session has replaced the one in the receipt.
	svc.sendLog = true
	svc.localACI = "me"
	svc.localDeviceID = 1
	now := uint64(time.Now().UnixMilli())
	var sent []uint64
	snd.sendHTTPMessage = func(_ context.Context, _ string, list *outgoingMessageList) error {
		sent = append(sent, list.Timestamp)
		return nil
	}
	text := "resend"
	if err := svc.SendContent(t.Context(), "requester-aci", false, &proto.Content{DataMessage: &proto.DataMessage{Body: &text}}, now, false, false); err != nil {
		t.Fatal(err)
	}
	if err := svc.handleRetryReceipt(t.Context(), "requester-aci", 1, now, other); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 || sent[0] != now || sent[1] != now {
		t.Fatal("incorrect resend", sent)
	}
	receiver.delivered = st.Delivered
	receiver.recordDelivery("requester-aci", 1, &proto.ReceiptMessage{Type: proto.ReceiptMessage_DELIVERY.Enum(), Timestamp: []uint64{now}})
	if err := svc.handleRetryReceipt(t.Context(), "requester-aci", 1, now, other); err != nil || len(sent) != 2 {
		t.Fatal("resent delivered message", err)
	}
}
