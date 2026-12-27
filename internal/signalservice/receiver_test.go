package signalservice

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

// mockDataStore is an in-memory implementation of receiverDataStore for testing.
type mockDataStore struct {
	blocked  store.BlockList
	contacts map[string]*store.Contact
	groups   map[string]*store.Group
	account  *store.Account
}

func newMockDataStore() *mockDataStore {
	return &mockDataStore{
		contacts: make(map[string]*store.Contact),
		groups:   make(map[string]*store.Group),
	}
}

func (m *mockDataStore) GetContactByACI(aci string) (*store.Contact, error) {
	return m.contacts[aci], nil
}

func (m *mockDataStore) SaveContact(c *store.Contact) error {
	m.contacts[c.ACI] = c
	return nil
}

func (m *mockDataStore) SaveContacts(contacts []*store.Contact) error {
	for _, c := range contacts {
		m.contacts[c.ACI] = c
	}
	return nil
}

func (m *mockDataStore) LoadAccount() (*store.Account, error) {
	return m.account, nil
}

func (m *mockDataStore) GetGroup(groupID string) (*store.Group, error) {
	return m.groups[groupID], nil
}

func (m *mockDataStore) SaveGroup(g *store.Group) error {
	m.groups[g.GroupID] = g
	return nil
}

func (m *mockDataStore) PNI() libsignal.IdentityKeyStore {
	return nil
}

// setupAliceAndBob creates two parties where Alice can encrypt messages to Bob.
// Bob's SQLite store is returned with pre-keys loaded for decryption.
// The returned encryptAsAlice function encrypts text as Alice → Bob.
func setupAliceAndBob(t *testing.T) (bobStore *store.Store, senderACI string, encryptAsAlice func(text string) ([]byte, uint8)) {
	t.Helper()

	// Alice (sender) identity.
	aliceIdentityPriv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(aliceIdentityPriv.Destroy)

	// Bob (receiver) — set up with SQLite store.
	dbPath := filepath.Join(t.TempDir(), "bob.db")
	bobSt, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bobSt.Close() })

	bobIdentityPriv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobIdentityPriv.Destroy()
	if err := bobSt.SetIdentity(bobIdentityPriv, 42); err != nil {
		t.Fatal(err)
	}

	bobIdentityPub, err := bobIdentityPriv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobIdentityPub.Destroy()

	// Bob's signed pre-key.
	bobSPKPriv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobSPKPriv.Destroy()

	bobSPKPub, err := bobSPKPriv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobSPKPub.Destroy()

	bobSPKPubBytes, err := bobSPKPub.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	bobSPKSig, err := bobIdentityPriv.Sign(bobSPKPubBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Bob's one-time pre-key.
	bobPreKeyPriv, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobPreKeyPriv.Destroy()

	bobPreKeyPub, err := bobPreKeyPriv.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobPreKeyPub.Destroy()

	// Bob's Kyber pre-key.
	bobKyberKP, err := libsignal.GenerateKyberKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer bobKyberKP.Destroy()

	bobKyberPub, err := bobKyberKP.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer bobKyberPub.Destroy()

	bobKyberPubBytes, err := bobKyberPub.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	bobKyberSig, err := bobIdentityPriv.Sign(bobKyberPubBytes)
	if err != nil {
		t.Fatal(err)
	}

	// Store Bob's pre-keys.
	bobPreKeyRec, err := libsignal.NewPreKeyRecord(100, bobPreKeyPub, bobPreKeyPriv)
	if err != nil {
		t.Fatal(err)
	}
	bobPreKeyData, err := bobPreKeyRec.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	bobPreKeyRec.Destroy()
	bobSt.StorePreKey(100, bobPreKeyData)

	bobSPKRec, err := libsignal.NewSignedPreKeyRecord(1, 1000, bobSPKPub, bobSPKPriv, bobSPKSig)
	if err != nil {
		t.Fatal(err)
	}
	bobSPKData, err := bobSPKRec.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	bobSPKRec.Destroy()
	bobSt.StoreSignedPreKey(1, bobSPKData)

	bobKyberRec, err := libsignal.NewKyberPreKeyRecord(200, 1000, bobKyberKP, bobKyberSig)
	if err != nil {
		t.Fatal(err)
	}
	bobKyberData, err := bobKyberRec.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	bobKyberRec.Destroy()
	bobSt.StoreKyberPreKey(200, bobKyberData)

	// Alice's session store (in-memory) for encrypting to Bob.
	aliceSessionStore := libsignal.NewMemorySessionStore()
	aliceIdentityStore := libsignal.NewMemoryIdentityKeyStore(aliceIdentityPriv, 1)

	// Process Bob's pre-key bundle on Alice's side.
	bobAddr, err := libsignal.NewAddress("bob-aci", 2)
	if err != nil {
		t.Fatal(err)
	}
	defer bobAddr.Destroy()

	bundle, err := libsignal.NewPreKeyBundle(
		42, 2,
		100, bobPreKeyPub,
		1, bobSPKPub, bobSPKSig,
		bobIdentityPub,
		200, bobKyberPub, bobKyberSig,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer bundle.Destroy()

	if err := libsignal.ProcessPreKeyBundle(bundle, bobAddr, testAddress(t, "18a41709-53f9-4cca-bbde-401db21d2f19", 1), aliceSessionStore, aliceIdentityStore, time.Now()); err != nil {
		t.Fatal(err)
	}

	senderACI = "18a41709-53f9-4cca-bbde-401db21d2f19"

	encryptAsAlice = func(text string) ([]byte, uint8) {
		t.Helper()
		timestamp := uint64(time.Now().UnixMilli())
		content := &proto.Content{
			DataMessage: &proto.DataMessage{
				Body:      &text,
				Timestamp: &timestamp,
			},
		}
		contentBytes, err := pb.Marshal(content)
		if err != nil {
			t.Fatal(err)
		}

		addr, err := libsignal.NewAddress("bob-aci", 2)
		if err != nil {
			t.Fatal(err)
		}
		defer addr.Destroy()

		ciphertext, err := libsignal.Encrypt(contentBytes, addr, testAddress(t, "18a41709-53f9-4cca-bbde-401db21d2f19", 1), aliceSessionStore, aliceIdentityStore, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		defer ciphertext.Destroy()

		msgType, err := ciphertext.Type()
		if err != nil {
			t.Fatal(err)
		}

		ct, err := ciphertext.Serialize()
		if err != nil {
			t.Fatal(err)
		}

		return ct, msgType
	}

	return bobSt, senderACI, encryptAsAlice
}

// buildEnvelopeWSMessage builds a WebSocketMessage containing an Envelope, as the server would send.
func buildEnvelopeWSMessage(t *testing.T, requestID uint64, senderACI string, senderDevice uint32, envelopeType proto.Envelope_Type, content []byte) []byte {
	t.Helper()

	timestamp := uint64(time.Now().UnixMilli())
	env := &proto.Envelope{
		Type:            envelopeType.Enum(),
		SourceServiceId: &senderACI,
		SourceDevice:    &senderDevice,
		Timestamp:       &timestamp,
		Content:         content,
	}
	envBytes, err := pb.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	verb := "PUT"
	path := "/api/v1/message"
	wsMsg := &proto.WebSocketMessage{
		Type: proto.WebSocketMessage_REQUEST.Enum(),
		Request: &proto.WebSocketRequestMessage{
			Id:   &requestID,
			Verb: &verb,
			Path: &path,
			Body: envBytes,
		},
	}
	data, err := pb.Marshal(wsMsg)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// wsServer starts a test WebSocket server that calls handler for each connection.
// The handler receives the accepted websocket and should send messages/read ACKs.
// The server blocks the handler goroutine until done is closed, preventing
// PersistentConn from reconnecting and replaying messages.
func wsServer(t *testing.T, handler func(ws *websocket.Conn, ctx context.Context)) (*httptest.Server, chan struct{}) {
	t.Helper()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		handler(ws, r.Context())
		// Block until test is done to prevent reconnect loops.
		<-done
	}))
	t.Cleanup(func() {
		close(done)
		srv.Close()
	})
	return srv, done
}

// newTestService creates a Service for testing with the given store.
func newTestService(t *testing.T, st *store.Store, apiURL, wsURL string, debugDir string) *Service {
	t.Helper()
	return NewService(ServiceConfig{
		APIURL:        apiURL,
		WSURL:         wsURL,
		Store:         st,
		Auth:          BasicAuth{Username: "bob-aci.2", Password: "password"},
		LocalACI:      "bob-aci",
		LocalDeviceID: 2,
		DebugDir:      debugDir,
	})
}

// newTestReceiver creates a Receiver for testing with mock data store and real crypto store.
// The data store is a lightweight in-memory mock; the crypto store holds real sessions/keys.
func newTestReceiver(t *testing.T, data receiverDataStore, crypto cryptoStore, debugDir string) *Receiver {
	t.Helper()
	return &Receiver{
		dataStore:   data,
		cryptoStore: crypto,
		debugDir:    debugDir,
		localACI:    "bob-aci", localDeviceID: 2,
		// No-op callbacks for tests that don't exercise retry receipts.
		sendRetryReceipt: func(ctx context.Context, senderACI string, senderDevice uint32, content []byte, msgType uint8, timestamp uint64) error {
			return nil
		},
		handleRetryReceipt: func(context.Context, string, uint32, uint64, *libsignal.PublicKey) error { return nil },
		getProfile:         func(ctx context.Context, aci string, profileKey []byte) (*profileResponse, error) { return nil, nil },
		fetchGroupDetails:  func(ctx context.Context, group *store.Group) error { return nil },
	}
}

func TestHandleEnvelopeDirect(t *testing.T) {
	bobStore, senderACI, encryptAsAlice := setupAliceAndBob(t)
	ct, _ := encryptAsAlice("direct test")
	binarySender := uuid.MustParse(senderACI)

	timestamp := uint64(time.Now().UnixMilli())
	senderDevice := uint32(1)
	env := &proto.Envelope{
		Type:                  proto.Envelope_PREKEY_BUNDLE.Enum(),
		SourceServiceIdBinary: binarySender[:],
		SourceDevice:          &senderDevice,
		Timestamp:             &timestamp,
		Content:               ct,
	}
	envBytes, err := pb.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	r := newTestReceiver(t, newMockDataStore(), bobStore, "")
	msg, err := r.handleEnvelope(context.Background(), envBytes)
	if err != nil {
		t.Fatal(err)
	}
	if msg == nil {
		t.Fatal("expected message, got nil")
	}
	if msg.Body != "direct test" {
		t.Errorf("body: got %q, want %q", msg.Body, "direct test")
	}
	if msg.Sender != senderACI {
		t.Errorf("sender: got %q, want %q", msg.Sender, senderACI)
	}
}

func TestHandleEnvelopeDeliveryReceipt(t *testing.T) {
	bobStore, senderACI, _ := setupAliceAndBob(t)

	senderDevice := uint32(1)
	timestamp := uint64(time.Now().UnixMilli())
	env := &proto.Envelope{
		Type:            proto.Envelope_SERVER_DELIVERY_RECEIPT.Enum(),
		SourceServiceId: &senderACI,
		SourceDevice:    &senderDevice,
		Timestamp:       &timestamp,
	}
	envBytes, err := pb.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	r := newTestReceiver(t, newMockDataStore(), bobStore, "")
	msg, err := r.handleEnvelope(context.Background(), envBytes)
	if err != nil {
		t.Fatal(err)
	}
	if msg == nil || msg.Receipt == nil || len(msg.Receipt.Timestamp) != 1 || msg.Receipt.Timestamp[0] != timestamp {
		t.Error("missing delivery receipt")
	}
}

func TestDumpEnvelope(t *testing.T) {
	bobStore, senderACI, encryptAsAlice := setupAliceAndBob(t)
	ct, _ := encryptAsAlice("dump test")

	timestamp := uint64(time.Now().UnixMilli())
	senderDevice := uint32(1)
	env := &proto.Envelope{
		Type:            proto.Envelope_PREKEY_BUNDLE.Enum(),
		SourceServiceId: &senderACI,
		SourceDevice:    &senderDevice,
		Timestamp:       &timestamp,
		Content:         ct,
	}
	envBytes, err := pb.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	debugDir := t.TempDir()

	r := newTestReceiver(t, newMockDataStore(), bobStore, debugDir)
	msg, err := r.handleEnvelope(context.Background(), envBytes)
	if err != nil {
		t.Fatal(err)
	}
	if msg == nil || msg.Body != "dump test" {
		t.Fatalf("unexpected message: %+v", msg)
	}

	// Verify dump files were written: one for envelope, one for content.
	entries, err := os.ReadDir(debugDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected 2 dump files (envelope + content), got %d", len(entries))
	}

	// Find envelope dump file.
	var envDumpName string
	for _, e := range entries {
		if strings.Contains(e.Name(), "PREKEY_BUNDLE") {
			envDumpName = e.Name()
			break
		}
	}
	if envDumpName == "" {
		t.Fatal("no envelope dump file found")
	}
	if !strings.HasSuffix(envDumpName, ".bin") {
		t.Errorf("expected .bin extension, got %q", envDumpName)
	}
	if !strings.Contains(envDumpName, senderACI[:8]) {
		t.Errorf("expected filename to contain sender prefix, got %q", envDumpName)
	}

	// Verify envelope dump contents match the raw envelope bytes.
	dumped, err := loadDump(filepath.Join(debugDir, envDumpName))
	if err != nil {
		t.Fatal(err)
	}
	if len(dumped) != len(envBytes) {
		t.Errorf("dump size: got %d, want %d", len(dumped), len(envBytes))
	}
	for i := range dumped {
		if dumped[i] != envBytes[i] {
			t.Fatalf("dump mismatch at byte %d", i)
		}
	}
}

func TestDumpEnvelopeNoOpWhenEmpty(t *testing.T) {
	bobStore, senderACI, encryptAsAlice := setupAliceAndBob(t)
	ct, _ := encryptAsAlice("no dump test")

	timestamp := uint64(time.Now().UnixMilli())
	senderDevice := uint32(1)
	env := &proto.Envelope{
		Type:            proto.Envelope_PREKEY_BUNDLE.Enum(),
		SourceServiceId: &senderACI,
		SourceDevice:    &senderDevice,
		Timestamp:       &timestamp,
		Content:         ct,
	}
	envBytes, err := pb.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}

	// Pass empty debugDir — should not create any files.
	r := newTestReceiver(t, newMockDataStore(), bobStore, "")
	msg, err := r.handleEnvelope(context.Background(), envBytes)
	if err != nil {
		t.Fatal(err)
	}
	if msg == nil || msg.Body != "no dump test" {
		t.Fatalf("unexpected message: %+v", msg)
	}
}

func TestReceivePreKeyMessage(t *testing.T) {
	bobStore, senderACI, encryptAsAlice := setupAliceAndBob(t)
	ct, _ := encryptAsAlice("Hello Bob!")

	srv, _ := wsServer(t, func(ws *websocket.Conn, ctx context.Context) {
		// Verify auth in query params is tested via URL construction test.
		data := buildEnvelopeWSMessage(t, 1, senderACI, 1, proto.Envelope_PREKEY_BUNDLE, ct)
		if err := ws.Write(ctx, websocket.MessageBinary, data); err != nil {
			return
		}
		// Read the ACK.
		_, ackData, err := ws.Read(ctx)
		if err != nil {
			t.Errorf("ws read ack: %v", err)
			return
		}
		var ackMsg proto.WebSocketMessage
		if err := pb.Unmarshal(ackData, &ackMsg); err != nil {
			t.Errorf("unmarshal ack: %v", err)
			return
		}
		if ackMsg.GetResponse().GetStatus() != 200 {
			t.Errorf("expected status 200, got %d", ackMsg.GetResponse().GetStatus())
		}
		if ackMsg.GetResponse().GetId() != 1 {
			t.Errorf("expected id 1, got %d", ackMsg.GetResponse().GetId())
		}
	})

	wsURL := "ws" + srv.URL[4:]
	svc := newTestService(t, bobStore, "", wsURL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var received []Message
	for msg, err := range svc.ReceiveMessages(ctx) {
		if err != nil {
			continue
		}
		received = append(received, msg)
		cancel() // Got our message, stop.
	}

	if len(received) != 1 {
		t.Fatalf("expected 1 message, got %d", len(received))
	}
	if received[0].Body != "Hello Bob!" {
		t.Errorf("body: got %q, want %q", received[0].Body, "Hello Bob!")
	}
	if received[0].Sender != senderACI {
		t.Errorf("sender: got %q, want %q", received[0].Sender, senderACI)
	}
	if received[0].Device != 1 {
		t.Errorf("device: got %d, want 1", received[0].Device)
	}
}

func TestReceiveCiphertextMessage(t *testing.T) {
	bobStore, senderACI, encryptAsAlice := setupAliceAndBob(t)

	// First message is PreKey — decrypt manually to establish session on Bob's side.
	ct1, _ := encryptAsAlice("first")

	aliceAddr, err := libsignal.NewAddress(senderACI, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer aliceAddr.Destroy()

	preKeyMsg, err := libsignal.DeserializePreKeySignalMessage(ct1)
	if err != nil {
		t.Fatal(err)
	}
	defer preKeyMsg.Destroy()

	_, err = libsignal.DecryptPreKeyMessage(preKeyMsg, aliceAddr, testAddress(t, "bob-aci", 2), bobStore, bobStore, bobStore, bobStore, bobStore)
	if err != nil {
		t.Fatal(err)
	}

	// Second message from Alice. Map ciphertext type to envelope type dynamically,
	// since without a full ratchet exchange it may still be PreKey.
	ct2, msgType := encryptAsAlice("second message")
	envType := proto.Envelope_PREKEY_BUNDLE
	if msgType == libsignal.CiphertextMessageTypeWhisper {
		envType = proto.Envelope_CIPHERTEXT
	}

	srv, _ := wsServer(t, func(ws *websocket.Conn, ctx context.Context) {
		data := buildEnvelopeWSMessage(t, 42, senderACI, 1, envType, ct2)
		if err := ws.Write(ctx, websocket.MessageBinary, data); err != nil {
			return
		}
		if _, _, err := ws.Read(ctx); err != nil {
			return
		}
	})

	wsURL := "ws" + srv.URL[4:]
	svc := newTestService(t, bobStore, "", wsURL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var received []Message
	for msg, err := range svc.ReceiveMessages(ctx) {
		if err != nil {
			continue
		}
		received = append(received, msg)
		cancel()
	}

	if len(received) != 1 {
		t.Fatalf("expected 1 message, got %d", len(received))
	}
	if received[0].Body != "second message" {
		t.Errorf("body: got %q, want %q", received[0].Body, "second message")
	}
}

func TestReceiveMultipleMessages(t *testing.T) {
	bobStore, senderACI, encryptAsAlice := setupAliceAndBob(t)

	// Send delivery receipt then a real text message.
	ct, _ := encryptAsAlice("actual text")

	srv, _ := wsServer(t, func(ws *websocket.Conn, ctx context.Context) {
		// Delivery receipt.
		data := buildEnvelopeWSMessage(t, 1, senderACI, 1, proto.Envelope_SERVER_DELIVERY_RECEIPT, nil)
		if err := ws.Write(ctx, websocket.MessageBinary, data); err != nil {
			return
		}
		if _, _, err := ws.Read(ctx); err != nil {
			return
		}

		// Real text message.
		data = buildEnvelopeWSMessage(t, 2, senderACI, 1, proto.Envelope_PREKEY_BUNDLE, ct)
		if err := ws.Write(ctx, websocket.MessageBinary, data); err != nil {
			return
		}
		if _, _, err := ws.Read(ctx); err != nil {
			return
		}
	})

	wsURL := "ws" + srv.URL[4:]
	svc := newTestService(t, bobStore, "", wsURL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var received []Message
	for msg, err := range svc.ReceiveMessages(ctx) {
		if err != nil {
			continue
		}
		received = append(received, msg)
		if len(received) == 2 {
			cancel()
		}
	}

	if len(received) != 2 || received[0].Receipt == nil {
		t.Fatalf("expected receipt and message, got %d", len(received))
	}
	if received[1].Body != "actual text" {
		t.Errorf("body: got %q, want %q", received[1].Body, "actual text")
	}
}

func TestReceiveWebSocketHeaders(t *testing.T) {
	auth := BasicAuth{Username: "abc-123.2", Password: "mypass"}
	headers := buildWebSocketHeaders(auth)

	authHeader := headers.Get("Authorization")
	if authHeader == "" {
		t.Fatal("missing Authorization header")
	}
	if !strings.HasPrefix(authHeader, "Basic ") {
		t.Errorf("Authorization header should start with 'Basic ', got %q", authHeader)
	}

	agent := headers.Get("X-Signal-Agent")
	if agent != "signal-go" {
		t.Errorf("X-Signal-Agent: got %q, want %q", agent, "signal-go")
	}

	stories := headers.Get("X-Signal-Receive-Stories")
	if stories != "false" {
		t.Errorf("X-Signal-Receive-Stories: got %q, want %q", stories, "false")
	}
}

func TestReceiveBreakClosesConnection(t *testing.T) {
	bobStore, senderACI, encryptAsAlice := setupAliceAndBob(t)

	ct1, _ := encryptAsAlice("message 1")
	ct2, _ := encryptAsAlice("message 2")

	srv, _ := wsServer(t, func(ws *websocket.Conn, ctx context.Context) {
		data := buildEnvelopeWSMessage(t, 1, senderACI, 1, proto.Envelope_PREKEY_BUNDLE, ct1)
		if err := ws.Write(ctx, websocket.MessageBinary, data); err != nil {
			return
		}
		if _, _, err := ws.Read(ctx); err != nil {
			return
		}

		data = buildEnvelopeWSMessage(t, 2, senderACI, 1, proto.Envelope_PREKEY_BUNDLE, ct2)
		if err := ws.Write(ctx, websocket.MessageBinary, data); err != nil {
			return
		}
		// Client may break before reading ACK.
		ws.Read(ctx)
	})

	wsURL := "ws" + srv.URL[4:]
	svc := newTestService(t, bobStore, "", wsURL, "")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	count := 0
	for msg, err := range svc.ReceiveMessages(ctx) {
		if err != nil {
			continue
		}
		count++
		_ = msg
		break // Break after first message.
	}

	if count != 1 {
		t.Errorf("expected 1 message before break, got %d", count)
	}
}

func TestPopulateContactInfoFetchesProfile(t *testing.T) {
	// Create a profile key and encrypt a name with it.
	profileKey := make([]byte, 32)
	for i := range profileKey {
		profileKey[i] = byte(i)
	}

	cipher, err := signalcrypto.NewProfileCipher(profileKey)
	if err != nil {
		t.Fatal(err)
	}

	encryptedName, err := cipher.EncryptString("Alice Smith", signalcrypto.GetTargetNameLength("Alice Smith"))
	if err != nil {
		t.Fatal(err)
	}
	encryptedNameB64 := base64.StdEncoding.EncodeToString(encryptedName)

	senderACI := "d7931635-28d9-49f3-b3d6-246245652744"

	// Mock data store with a contact that has profile key but no name.
	mock := newMockDataStore()
	mock.contacts[senderACI] = &store.Contact{
		ACI:        senderACI,
		ProfileKey: profileKey,
	}

	// Build receiver with a getProfile stub that returns the encrypted name.
	profileFetched := false
	r := &Receiver{
		dataStore: mock,
		localACI:  "local-aci",
		getProfile: func(ctx context.Context, aci string, pk []byte) (*profileResponse, error) {
			profileFetched = true
			return &profileResponse{Name: encryptedNameB64}, nil
		},
		fetchGroupDetails: func(ctx context.Context, group *store.Group) error { return nil },
	}

	msg := &Message{Sender: senderACI}
	r.populateContactInfo(context.Background(), msg)

	if !profileFetched {
		t.Error("expected profile to be fetched")
	}
	if msg.SenderName != "Alice Smith" {
		t.Errorf("SenderName: got %q, want %q", msg.SenderName, "Alice Smith")
	}
	// Verify name was cached in mock store.
	if mock.contacts[senderACI].Name != "Alice Smith" {
		t.Errorf("cached name: got %q, want %q", mock.contacts[senderACI].Name, "Alice Smith")
	}
}

func TestPopulateContactInfoSkipsWhenNameExists(t *testing.T) {
	senderACI := "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"

	mock := newMockDataStore()
	mock.contacts[senderACI] = &store.Contact{
		ACI:        senderACI,
		Name:       "Existing Name",
		ProfileKey: make([]byte, 32),
	}

	profileFetched := false
	r := &Receiver{
		dataStore: mock,
		localACI:  "local-aci",
		getProfile: func(ctx context.Context, aci string, pk []byte) (*profileResponse, error) {
			profileFetched = true
			return nil, nil
		},
		fetchGroupDetails: func(ctx context.Context, group *store.Group) error { return nil },
	}

	msg := &Message{Sender: senderACI}
	r.populateContactInfo(context.Background(), msg)

	if profileFetched {
		t.Error("profile should not be fetched when name already exists")
	}
	if msg.SenderName != "Existing Name" {
		t.Errorf("SenderName: got %q, want %q", msg.SenderName, "Existing Name")
	}
}

func TestPopulateContactInfoNoProfileKeyNoFetch(t *testing.T) {
	senderACI := "11111111-2222-3333-4444-555555555555"

	mock := newMockDataStore()
	mock.contacts[senderACI] = &store.Contact{
		ACI: senderACI,
		// No ProfileKey, no Name.
	}

	profileFetched := false
	r := &Receiver{
		dataStore: mock,
		localACI:  "local-aci",
		getProfile: func(ctx context.Context, aci string, pk []byte) (*profileResponse, error) {
			profileFetched = true
			return nil, nil
		},
		fetchGroupDetails: func(ctx context.Context, group *store.Group) error { return nil },
	}

	msg := &Message{Sender: senderACI}
	r.populateContactInfo(context.Background(), msg)

	if profileFetched {
		t.Error("profile should not be fetched when no profile key available")
	}
	if msg.SenderName != "" {
		t.Errorf("SenderName: got %q, want empty", msg.SenderName)
	}
}

func TestServiceID(t *testing.T) {
	id := uuid.New()
	if serviceID(id[:], "") != id.String() || serviceID(append([]byte{1}, id[:]...), "") != "PNI:"+id.String() || serviceID([]byte{1, 2}, "legacy") != "" || serviceID(nil, "legacy") != "legacy" {
		t.Fatal("incorrect service address")
	}
}

func (m *mockDataStore) SetSyncKeys(key []byte, pool string, media []byte) error {
	m.account.MasterKey = key
	m.account.AccountEntropyPool = pool
	m.account.MediaRootBackupKey = media
	return nil
}

func (m *mockDataStore) BlockList() (store.BlockList, error)           { return m.blocked, nil }
func (m *mockDataStore) SaveBlockList(list store.BlockList) error      { m.blocked = list; return nil }
func (m *mockDataStore) UpdateConfiguration(store.Configuration) error { return nil }

func (m *mockDataStore) SaveStickerPack(store.StickerPack) error { return nil }

func (m *mockDataStore) SaveContactTimer(string, uint32, uint32) error { return nil }

func (m *mockDataStore) ApplyIdentityTrust(string, []byte, int) error { return nil }
