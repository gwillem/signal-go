package signalservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"iter"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/signalws"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

// Receiver handles incoming Signal messages: decryption, routing, contact/group
// enrichment, and retry receipts. It is created by Service.ReceiveMessages and
// operates against interfaces to enable testing with mocks.
type Receiver struct {
	delivered         func(string, uint32, []uint64) error
	staging           bool
	replyToSync       func(context.Context, string, uint32, proto.SyncMessage_Request_Type) error
	ignoreAvatars     bool
	applyNumberChange func(*proto.SyncMessage_PniChangeNumber, string) error
	dataStore         receiverDataStore
	cryptoStore       cryptoStore
	logger            *log.Logger
	debugDir          string
	localACI          string
	localDeviceID     int
	httpTransport     http.RoundTripper

	// Callbacks for cross-boundary operations (provided by Service).
	sendRetryReceipt   func(ctx context.Context, senderACI string, senderDevice uint32, content []byte, msgType uint8, timestamp uint64) error
	handleRetryReceipt func(context.Context, string, uint32, uint64, *libsignal.PublicKey) error
	getProfile         func(ctx context.Context, aci string, profileKey []byte) (*profileResponse, error)
	fetchGroupDetails  func(ctx context.Context, group *store.Group) error
}

// Message represents a received Signal message.
type Message struct {
	ServerReceivedTimestamp  uint64
	ServerDeliveredTimestamp uint64
	UnidentifiedSender       bool
	SyncRead                 []*proto.SyncMessage_Read `json:"-"`
	SyncBlocked              store.BlockList           `json:"-"`
	ContactsSync             bool                      `json:"-"`
	ReceiptWhen              uint64                    `json:"-"`
	Data                     *proto.DataMessage        `json:"-"`
	EditTarget               uint64                    `json:"-"`
	Typing                   *proto.TypingMessage      `json:"-"`
	Receipt                  *proto.ReceiptMessage     `json:"-"`
	Story                    *proto.StoryMessage       `json:"-"`
	IsSync                   bool                      `json:"-"`
	Sender                   string                    // sender ACI UUID
	SenderNumber             string                    // sender phone number (if known from contacts)
	SenderName               string                    // sender display name (if known from contacts)
	Device                   uint32                    // sender device ID
	Timestamp                time.Time                 // sender timestamp
	Body                     string                    // text content
	SyncTo                   string                    // recipient ACI if this is a SyncMessage (sent by our other device)
	SyncToNumber             string                    // recipient phone number (if known from contacts)
	SyncToName               string                    // recipient display name (if known from contacts)
	GroupID                  string                    // group identifier (hex) if this is a group message
	GroupName                string                    // group name (if known)
}

// ReceiveMessages connects to the authenticated WebSocket and returns an iterator
// that yields received text messages. The iterator stops when the context is
// cancelled or when the caller breaks out of the range loop.
func (s *Service) ReceiveMessages(ctx context.Context) iter.Seq2[Message, error] {
	return func(yield func(Message, error) bool) {
		if !s.receiving.CompareAndSwap(false, true) {
			yield(Message{}, fmt.Errorf("receiver: already running"))
			return
		}
		defer s.receiving.Store(false)

		wsEndpoint := s.wsURL + "/v1/websocket/"
		headers := buildWebSocketHeaders(s.auth)
		if s.receiveStories {
			headers.Set("X-Signal-Receive-Stories", "true")
		}
		logf(s.logger, "connecting to WebSocket url=%s user=%s", wsEndpoint, s.auth.Username)
		conn, err := signalws.DialPersistent(ctx, wsEndpoint, s.httpTransport,
			signalws.WithHeaders(headers),
			signalws.WithKeepAliveCallback(func(rtt time.Duration) {
				logf(s.logger, "keep-alive OK rtt=%s", rtt)
			}),
		)
		if err != nil {
			yield(Message{}, fmt.Errorf("receiver: dial: %w", err))
			return
		}
		defer conn.Close()
		logf(s.logger, "connected, waiting for messages")

		r := &Receiver{
			staging: s.staging(), ignoreAvatars: s.ignoreAvatars,
			applyNumberChange: s.applyNumberChange, replyToSync: s.replyToSync,
			dataStore:   s.store,
			cryptoStore: s.store,
			logger:      s.logger,
			debugDir:    s.debugDir,
			localACI:    s.localACI, localDeviceID: s.localDeviceID,
			httpTransport:      s.httpTransport,
			sendRetryReceipt:   s.sendRetryReceipt,
			handleRetryReceipt: s.handleRetryReceipt, delivered: s.store.Delivered,
			getProfile:        s.GetProfile,
			fetchGroupDetails: s.FetchGroupDetails,
		}
		r.run(ctx, conn, yield)
	}
}

// run is the main message loop for the Receiver.
func (r *Receiver) run(ctx context.Context, conn wsConn, yield func(Message, error) bool) {
	for {
		wsMsg, err := conn.ReadMessage(ctx)
		if err != nil {
			if ctx.Err() != nil {
				logf(r.logger, "context cancelled, stopping")
				return
			}
			logf(r.logger, "read error: %v", err)
			if !yield(Message{}, fmt.Errorf("receiver: read: %w", err)) {
				return
			}
			continue
		}

		logf(r.logger, "ws message type=%v", wsMsg.GetType())

		// Only process REQUEST messages.
		if wsMsg.GetType() != proto.WebSocketMessage_REQUEST {
			if wsMsg.GetType() == proto.WebSocketMessage_RESPONSE {
				resp := wsMsg.GetResponse()
				logf(r.logger, "ws response id=%d status=%d message=%s", resp.GetId(), resp.GetStatus(), resp.GetMessage())
			}
			continue
		}
		req := wsMsg.GetRequest()
		logf(r.logger, "ws request verb=%s path=%s id=%d bodyLen=%d", req.GetVerb(), req.GetPath(), req.GetId(), len(req.GetBody()))

		if req.GetVerb() != "PUT" || req.GetPath() != "/api/v1/message" {
			// ACK non-message requests.
			if req.GetId() != 0 {
				_ = conn.SendResponse(ctx, req.GetId(), 200, "OK")
			}
			continue
		}

		msg, err := r.handleEnvelope(ctx, req.GetBody())
		if err != nil {
			// ACK even on decrypt failure — server won't retry.
			_ = conn.SendResponse(ctx, req.GetId(), 200, "OK")
			if !yield(Message{}, fmt.Errorf("receiver: %w", err)) {
				return
			}
			continue
		}

		// ACK after successful decryption.
		_ = conn.SendResponse(ctx, req.GetId(), 200, "OK")

		if msg == nil {
			// Internal control message.
			continue
		}

		for _, header := range req.GetHeaders() {
			if name, v, ok := strings.Cut(header, ":"); ok && strings.EqualFold(name, "X-Signal-Timestamp") {
				msg.ServerDeliveredTimestamp, _ = strconv.ParseUint(strings.TrimSpace(v), 10, 64)
				break
			}
		}
		if !yield(*msg, nil) {
			return
		}
	}
}

// serviceID handles the binary fields used by current Signal servers and
// the older string fields. ACI is 16 bytes, PNI adds a leading kind byte.
func serviceID(raw []byte, legacy string) string {
	if len(raw) == 0 {
		return legacy
	}
	var prefix string
	if len(raw) == 17 && raw[0] == 1 {
		prefix = "PNI:"
		raw = raw[1:]
	}
	id, err := uuid.FromBytes(raw)
	if err != nil || id == uuid.Nil {
		return ""
	}
	return prefix + id.String()
}

// handleEnvelope parses an Envelope protobuf and decrypts the content.
// Returns nil, nil for internal control traffic.
func (r *Receiver) handleEnvelope(ctx context.Context, data []byte) (result *Message, err error) {
	var env proto.Envelope
	if err := pb.Unmarshal(data, &env); err != nil {
		return nil, fmt.Errorf("unmarshal envelope: %w", err)
	}

	dumpEnvelope(r.debugDir, data, &env, r.logger)

	envType := env.GetType()
	defer func() {
		if result != nil {
			result.ServerReceivedTimestamp = env.GetServerTimestamp()
			result.UnidentifiedSender = envType == proto.Envelope_UNIDENTIFIED_SENDER
		}
	}()
	senderACI := serviceID(env.SourceServiceIdBinary, env.GetSourceServiceId())
	destServiceID := serviceID(env.DestinationServiceIdBinary, env.GetDestinationServiceId())
	if (len(env.DestinationServiceIdBinary) > 0 && destServiceID == "") || (envType != proto.Envelope_UNIDENTIFIED_SENDER && envType != proto.Envelope_SERVER_DELIVERY_RECEIPT && senderACI == "") {
		return nil, fmt.Errorf("missing or invalid envelope service ID")
	}
	logf(r.logger, "envelope type=%v sender=%s device=%d timestamp=%d contentLen=%d destination=%s",
		envType, senderACI, env.GetSourceDevice(), env.GetTimestamp(), len(env.GetContent()), destServiceID)

	// Use PNI identity if message is addressed to our PNI.
	// iPhone sends messages to PNI when the contact was discovered via phone number lookup (CDSI).
	var identityStore libsignal.IdentityKeyStore = r.cryptoStore

	if strings.HasPrefix(destServiceID, "PNI:") {
		logf(r.logger, "message addressed to PNI, using PNI identity for decryption")
		identityStore = r.dataStore.PNI()
	}

	if envType == proto.Envelope_SERVER_DELIVERY_RECEIPT {
		if senderACI == "" || env.GetSourceDevice() == 0 || env.GetTimestamp() == 0 {
			return nil, nil
		}
		if blocked, err := r.blocked(senderACI, &proto.Content{}); err != nil || blocked {
			return nil, err
		}
		receipt := &proto.ReceiptMessage{Type: proto.ReceiptMessage_DELIVERY.Enum(), Timestamp: []uint64{env.GetTimestamp()}}
		r.recordDelivery(senderACI, env.GetSourceDevice(), receipt)
		msg := &Message{Sender: senderACI, Device: env.GetSourceDevice(), Timestamp: time.UnixMilli(int64(env.GetTimestamp())), Receipt: receipt, ReceiptWhen: env.GetServerTimestamp()}
		if contact, err := r.dataStore.GetContactByACI(senderACI); err == nil && contact != nil {
			msg.SenderNumber = contact.Number
			msg.SenderName = contact.Name
		}
		return msg, nil
	}
	// Only handle known envelope types.
	switch envType {
	case proto.Envelope_CIPHERTEXT, proto.Envelope_PREKEY_BUNDLE, proto.Envelope_UNIDENTIFIED_SENDER, proto.Envelope_PLAINTEXT_CONTENT:
		// Proceed below.
	default:
		logf(r.logger, "skipping unsupported envelope type=%v", envType)
		return nil, nil
	}

	content := env.GetContent()
	if len(content) == 0 {
		return nil, fmt.Errorf("empty envelope content")
	}

	senderDevice := env.GetSourceDevice()

	// Handle PLAINTEXT_CONTENT (retry receipts).
	if envType == proto.Envelope_PLAINTEXT_CONTENT {
		if strings.HasPrefix(destServiceID, "PNI:") {
			return nil, nil
		}
		return r.handlePlaintextContent(ctx, content, senderACI, senderDevice)
	}

	localID := r.localACI
	if strings.HasPrefix(destServiceID, "PNI:") {
		localID = destServiceID
	}
	local, err := libsignal.NewAddress(localID, uint32(r.localDeviceID))
	if err != nil {
		return nil, fmt.Errorf("local address: %w", err)
	}
	defer local.Destroy()
	var plaintext []byte

	switch envType {
	case proto.Envelope_UNIDENTIFIED_SENDER:
		pt, aci, dev, msg, err := r.decryptSealedSender(ctx, content, &env, local, identityStore)
		if err != nil {
			return nil, err
		}
		if msg != nil {
			return msg, nil // plaintext content handled inline
		}
		plaintext, senderACI, senderDevice = pt, aci, dev

	case proto.Envelope_PREKEY_BUNDLE, proto.Envelope_CIPHERTEXT:
		pt, err := r.decryptCiphertextOrPreKey(envType, content, senderACI, senderDevice, local, identityStore)
		if err != nil {
			return nil, err
		}
		plaintext = pt
	}

	// Strip Signal transport padding: content is followed by 0x80 then 0x00 bytes.
	plaintext = stripPadding(plaintext)

	// Dump received Content for debugging comparison with sent messages.
	dumpContent(r.debugDir, "recv", senderACI, env.GetTimestamp(), plaintext, r.logger)

	// Parse decrypted Content protobuf.
	var contentProto proto.Content
	if err := pb.Unmarshal(plaintext, &contentProto); err != nil {
		return nil, fmt.Errorf("unmarshal content: %w", err)
	}

	// Log what's inside the Content.
	logf(r.logger, "content hasDataMessage=%v hasSyncMessage=%v hasTypingMessage=%v hasReceiptMessage=%v hasCallMessage=%v hasSKDM=%v hasDecryptionError=%v",
		contentProto.DataMessage != nil, contentProto.SyncMessage != nil,
		contentProto.TypingMessage != nil, contentProto.ReceiptMessage != nil,
		contentProto.CallMessage != nil, len(contentProto.SenderKeyDistributionMessage) > 0,
		len(contentProto.DecryptionErrorMessage) > 0)

	// Log DecryptionErrorMessage details (retry request from recipient who couldn't decrypt our message).
	if dem := contentProto.GetDecryptionErrorMessage(); len(dem) > 0 {
		var errMsg proto.DecryptionErrorMessage
		if err := pb.Unmarshal(dem, &errMsg); err != nil {
			logf(r.logger, "failed to unmarshal DecryptionErrorMessage: %v", err)
		} else {
			logf(r.logger, "RETRY REQUEST: timestamp=%d deviceId=%d ratchetKeyLen=%d",
				errMsg.GetTimestamp(), errMsg.GetDeviceId(), len(errMsg.GetRatchetKey()))
		}
	}

	// Process sender key distribution message if present.
	// This must happen before we try to decrypt any sender key messages from this sender.
	if skdm := contentProto.GetSenderKeyDistributionMessage(); len(skdm) > 0 {
		if err := r.processSenderKeyDistribution(senderACI, senderDevice, skdm); err != nil {
			// Log but don't fail - the sender can resend the distribution message
			logf(r.logger, "failed to process sender key distribution: %v", err)
		}
	}

	if senderACI != r.localACI {
		if blocked, err := r.blocked(senderACI, &contentProto); blocked || err != nil {
			return nil, err
		}
	}
	r.recordDelivery(senderACI, senderDevice, contentProto.ReceiptMessage)
	if contentProto.TypingMessage != nil || contentProto.ReceiptMessage != nil || contentProto.StoryMessage != nil {
		msg := &Message{Sender: senderACI, Device: senderDevice, Timestamp: time.UnixMilli(int64(env.GetTimestamp())), Typing: contentProto.TypingMessage, Receipt: contentProto.ReceiptMessage, Story: contentProto.StoryMessage}
		if group := msg.Story.GetGroup(); group != nil {
			r.populateGroupInfo(msg, group.MasterKey, int(group.GetRevision()))
		}
		if contact, err := r.dataStore.GetContactByACI(senderACI); err == nil && contact != nil {
			msg.SenderNumber = contact.Number
			msg.SenderName = contact.Name
		}
		return msg, nil
	}
	if dm := dataMessage(&contentProto); dm != nil {
		if err := r.updateTimer(senderACI, dm); err != nil {
			return nil, err
		}
		// Store sender's profile key if provided (needed for sealed sender replies).
		if len(dm.ProfileKey) == 32 {
			if err := r.saveContactProfileKey(senderACI, dm.ProfileKey); err != nil {
				logf(r.logger, "failed to save profile key: %v", err)
			}
		}

		msg := &Message{
			Sender:    senderACI,
			Device:    senderDevice,
			Timestamp: time.UnixMilli(int64(env.GetTimestamp())),
			Body:      dm.GetBody(), Data: dm, EditTarget: contentProto.GetEditMessage().GetTargetSentTimestamp(),
		}

		// Handle group context if present
		if gv2 := dm.GetGroupV2(); gv2 != nil && len(gv2.GetMasterKey()) == 32 {
			r.populateGroupInfo(msg, gv2.GetMasterKey(), int(gv2.GetRevision()))
		}

		r.populateContactInfo(ctx, msg)
		return msg, nil
	}

	// Handle SyncMessage subtypes.
	if sm := contentProto.GetSyncMessage(); sm != nil {
		if senderACI == "" || senderACI != r.localACI {
			return nil, fmt.Errorf("sync message from a different account")
		}
		if verified := sm.GetVerified(); verified != nil {
			if senderDevice == 0 || int(senderDevice) == r.localDeviceID {
				return nil, fmt.Errorf("invalid verification sync device")
			}
			return nil, r.applyVerification(verified)
		}
		if req := sm.GetRequest(); req != nil && r.replyToSync != nil {
			return nil, r.replyToSync(ctx, senderACI, senderDevice, req.GetType())
		}
		if change := sm.GetPniChangeNumber(); change != nil {
			if senderDevice != 1 || r.localDeviceID == 1 || r.applyNumberChange == nil {
				return nil, fmt.Errorf("unauthorized number change")
			}
			pni := serviceID(env.GetUpdatedPniBinary(), env.GetUpdatedPni())
			return nil, r.applyNumberChange(change, pni)
		}
		if sm.Sent != nil && sm.Sent.Timestamp == nil {
			return nil, fmt.Errorf("sync message missing sent timestamp")
		}
		logf(r.logger, "SyncMessage: sent=%v contacts=%v request=%v read=%v keys=%v",
			sm.Sent != nil, sm.Contacts != nil, sm.Request != nil, sm.Read != nil, sm.Keys != nil)

		// SyncMessage.Sent: message sent by our other device.
		if sent := sm.GetSent(); sent != nil {
			if story := sent.GetStoryMessage(); story != nil {
				msg := &Message{Sender: senderACI, Device: senderDevice, Timestamp: time.UnixMilli(int64(sent.GetTimestamp())), Story: story, IsSync: true, SyncTo: serviceID(sent.DestinationServiceIdBinary, sent.GetDestinationServiceId())}
				if group := story.GetGroup(); group != nil {
					r.populateGroupInfo(msg, group.MasterKey, int(group.GetRevision()))
				}
				return msg, nil
			}
			dm := sent.GetMessage()
			if sent.EditMessage != nil {
				dm = sent.EditMessage.DataMessage
			}
			if dm != nil {
				recipient := serviceID(sent.DestinationServiceIdBinary, sent.GetDestinationServiceId())
				if err := r.updateTimer(recipient, dm); err != nil {
					return nil, err
				}
				msg := &Message{
					Sender:    senderACI,
					Device:    senderDevice,
					Timestamp: time.UnixMilli(int64(sent.GetTimestamp())),
					Body:      dm.GetBody(),
					SyncTo:    recipient, Data: dm, IsSync: true, EditTarget: sent.GetEditMessage().GetTargetSentTimestamp(),
				}

				// Handle group context if present
				if gv2 := dm.GetGroupV2(); gv2 != nil && len(gv2.GetMasterKey()) == 32 {
					r.populateGroupInfo(msg, gv2.GetMasterKey(), int(gv2.GetRevision()))
				}

				r.populateContactInfo(ctx, msg)
				return msg, nil
			}
		}

		for _, op := range sm.StickerPackOperation {
			if op.Type == nil || len(op.PackId) != 16 || len(op.PackKey) != 32 {
				continue
			}
			switch op.GetType() {
			case proto.SyncMessage_StickerPackOperation_INSTALL, proto.SyncMessage_StickerPackOperation_REMOVE:
				if err := r.dataStore.SaveStickerPack(store.StickerPack{ID: op.PackId, Key: op.PackKey, Installed: op.GetType() == proto.SyncMessage_StickerPackOperation_INSTALL}); err != nil {
					return nil, err
				}
			}
		}
		syncEvent := func() *Message {
			return &Message{Sender: senderACI, Device: senderDevice, Timestamp: time.UnixMilli(int64(env.GetTimestamp())), IsSync: true}
		}
		if len(sm.Read) > 0 {
			msg := syncEvent()
			msg.SyncRead = sm.Read
			return msg, nil
		}
		if cfg := sm.GetConfiguration(); cfg != nil {
			return nil, r.dataStore.UpdateConfiguration(store.Configuration{ReadReceipts: cfg.ReadReceipts, TypingIndicators: cfg.TypingIndicators, UnidentifiedDeliveryIndicators: cfg.UnidentifiedDeliveryIndicators, LinkPreviews: cfg.LinkPreviews})
		}
		if blocked := sm.GetBlocked(); blocked != nil {
			msg := syncEvent()
			msg.SyncBlocked = parseBlockList(blocked)
			return msg, r.dataStore.SaveBlockList(msg.SyncBlocked)
		}
		if r.localDeviceID == 1 {
			return nil, nil
		}
		if keys := sm.GetKeys(); keys != nil && senderDevice == 1 {
			master := keys.Master
			if pool := keys.GetAccountEntropyPool(); pool != "" {
				var err error
				master, err = libsignal.StorageMasterKey(pool)
				if err != nil {
					return nil, err
				}
			}
			if len(master) > 0 {
				return nil, r.dataStore.SetSyncKeys(master, keys.GetAccountEntropyPool(), keys.MediaRootBackupKey)
			}
		}
		// SyncMessage.Contacts: contact sync from primary device.
		if contacts := sm.GetContacts(); contacts != nil {
			if err := r.handleContactSync(ctx, contacts); err != nil {
				logf(r.logger, "contact sync error: %v", err)
				return nil, nil
			}
			msg := syncEvent()
			msg.ContactsSync = true
			return msg, nil
		}
	}

	// Handle DecryptionErrorMessage (retry receipt) inside Content proto.
	// Signal-Android sends retry receipts this way (encrypted, inside Content).
	if demBytes := contentProto.GetDecryptionErrorMessage(); len(demBytes) > 0 {
		logf(r.logger, "received DecryptionErrorMessage in Content from=%s device=%d", senderACI, senderDevice)
		if strings.HasPrefix(destServiceID, "PNI:") {
			return nil, nil
		}
		return r.handleDecryptionErrorBytes(ctx, demBytes, senderACI, senderDevice)
	}

	logf(r.logger, "skipping non-text content")
	return nil, nil
}

// decryptSealedSender decrypts a sealed sender (UNIDENTIFIED_SENDER) envelope.
// Returns decrypted plaintext, sender ACI, sender device, and optionally a Message
// if the inner content was plaintext (retry receipt) handled inline.
func (r *Receiver) decryptSealedSender(ctx context.Context, content []byte, env *proto.Envelope, local *libsignal.Address, identityStore libsignal.IdentityKeyStore) ([]byte, string, uint32, *Message, error) {
	logf(r.logger, "decrypting sealed sender message (version byte=0x%02x, len=%d)", content[0], len(content))

	// Log identity key fingerprint for debugging sealed sender decryption failures.
	if identityKey, err := identityStore.GetIdentityKeyPair(); err == nil {
		if pub, err := identityKey.PublicKey(); err == nil {
			if data, err := pub.Serialize(); err == nil && len(data) >= 8 {
				logf(r.logger, "sealed sender: trying identity key fingerprint=%x", data[:8])
			}
			pub.Destroy()
		}
		identityKey.Destroy()
	}

	// Step 1: Decrypt outer sealed sender layer → USMC (uses only identity key for ECDH).
	usmc, err := libsignal.SealedSenderDecryptToUSMC(content, identityStore)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender decrypt outer: %w", err)
	}
	defer usmc.Destroy()

	// Step 2: Validate sender certificate.
	cert, err := usmc.GetSenderCert()
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender get cert: %w", err)
	}
	defer cert.Destroy()

	trustRoots, err := loadTrustRoots(r.staging)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("load trust roots: %w", err)
	}
	for _, root := range trustRoots {
		defer root.Destroy()
	}

	valid, err := cert.ValidateWithTrustRoots(trustRoots, env.GetServerTimestamp())
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender validate cert: %w", err)
	}
	if !valid {
		return nil, "", 0, nil, fmt.Errorf("sealed sender: invalid sender certificate")
	}

	// Extract sender info from certificate.
	senderACI, err := cert.SenderUUID()
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender sender UUID: %w", err)
	}
	senderDevice, err := cert.DeviceID()
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender device ID: %w", err)
	}
	logf(r.logger, "sealed sender from=%s device=%d", senderACI, senderDevice)

	// Step 3: Decrypt inner message (supports Kyber/PQXDH via full store).
	msgType, err := usmc.MsgType()
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender msg type: %w", err)
	}
	innerContent, err := usmc.Contents()
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender contents: %w", err)
	}

	addr, err := libsignal.NewAddress(senderACI, senderDevice)
	if err != nil {
		return nil, "", 0, nil, fmt.Errorf("sealed sender address: %w", err)
	}
	defer addr.Destroy()

	st := r.cryptoStore
	var plaintext []byte
	switch msgType {
	case libsignal.CiphertextMessageTypePreKey:
		logf(r.logger, "sealed sender: decrypting inner pre-key message")
		preKeyMsg, err := libsignal.DeserializePreKeySignalMessage(innerContent)
		if err != nil {
			r.sendRetryReceiptAsync(ctx, senderACI, senderDevice, innerContent, msgType, env.GetTimestamp())
			return nil, "", 0, nil, fmt.Errorf("sealed sender deserialize pre-key: %w", err)
		}
		defer preKeyMsg.Destroy()
		plaintext, err = libsignal.DecryptPreKeyMessage(preKeyMsg, addr, local, st, identityStore, st, st, st)
		if err != nil {
			r.sendRetryReceiptAsync(ctx, senderACI, senderDevice, innerContent, msgType, env.GetTimestamp())
			return nil, "", 0, nil, fmt.Errorf("sealed sender decrypt pre-key: %w", err)
		}

	case libsignal.CiphertextMessageTypeWhisper:
		logf(r.logger, "sealed sender: decrypting inner whisper message")
		sigMsg, err := libsignal.DeserializeSignalMessage(innerContent)
		if err != nil {
			r.sendRetryReceiptAsync(ctx, senderACI, senderDevice, innerContent, msgType, env.GetTimestamp())
			return nil, "", 0, nil, fmt.Errorf("sealed sender deserialize whisper: %w", err)
		}
		defer sigMsg.Destroy()
		plaintext, err = libsignal.DecryptMessage(sigMsg, addr, local, st, identityStore)
		if err != nil {
			r.sendRetryReceiptAsync(ctx, senderACI, senderDevice, innerContent, msgType, env.GetTimestamp())
			return nil, "", 0, nil, fmt.Errorf("sealed sender decrypt whisper: %w", err)
		}

	case libsignal.CiphertextMessageTypeSenderKey:
		logf(r.logger, "sealed sender: decrypting inner sender key message")
		plaintext, err = libsignal.GroupDecryptMessage(innerContent, addr, st)
		if err != nil {
			r.sendRetryReceiptAsync(ctx, senderACI, senderDevice, innerContent, msgType, env.GetTimestamp())
			return nil, "", 0, nil, fmt.Errorf("sealed sender decrypt sender key: %w", err)
		}

	case libsignal.CiphertextMessageTypePlaintext:
		logf(r.logger, "sealed sender: processing plaintext message (retry receipt)")
		if strings.HasPrefix(serviceID(env.DestinationServiceIdBinary, env.GetDestinationServiceId()), "PNI:") {
			return nil, "", 0, nil, nil
		}
		msg, err := r.handlePlaintextContent(ctx, innerContent, senderACI, senderDevice)
		return nil, "", 0, msg, err

	default:
		return nil, "", 0, nil, fmt.Errorf("sealed sender: unsupported inner message type %d", msgType)
	}

	return plaintext, senderACI, senderDevice, nil, nil
}

// decryptCiphertextOrPreKey decrypts a PREKEY_BUNDLE or CIPHERTEXT envelope.
func (r *Receiver) decryptCiphertextOrPreKey(envType proto.Envelope_Type, content []byte, senderACI string, senderDevice uint32, local *libsignal.Address, identityStore libsignal.IdentityKeyStore) ([]byte, error) {
	addr, err := libsignal.NewAddress(senderACI, senderDevice)
	if err != nil {
		return nil, fmt.Errorf("create address: %w", err)
	}
	defer addr.Destroy()

	st := r.cryptoStore

	switch envType {
	case proto.Envelope_PREKEY_BUNDLE:
		logf(r.logger, "decrypting pre-key message")
		preKeyMsg, err := libsignal.DeserializePreKeySignalMessage(content)
		if err != nil {
			return nil, fmt.Errorf("deserialize pre-key message: %w", err)
		}
		defer preKeyMsg.Destroy()

		if signedPreKeyID, err := preKeyMsg.SignedPreKeyID(); err == nil {
			logf(r.logger, "pre-key message signed_pre_key_id=%d", signedPreKeyID)
		}
		if preKeyID, err := preKeyMsg.PreKeyID(); err == nil {
			logf(r.logger, "pre-key message pre_key_id=%d (0 means none)", preKeyID)
		}
		if version, err := preKeyMsg.Version(); err == nil {
			logf(r.logger, "pre-key message version=%d", version)
		}

		return libsignal.DecryptPreKeyMessage(preKeyMsg, addr, local, st, identityStore, st, st, st)

	case proto.Envelope_CIPHERTEXT:
		logf(r.logger, "decrypting ciphertext message")
		sigMsg, err := libsignal.DeserializeSignalMessage(content)
		if err != nil {
			return nil, fmt.Errorf("deserialize signal message: %w", err)
		}
		defer sigMsg.Destroy()

		return libsignal.DecryptMessage(sigMsg, addr, local, st, identityStore)

	default:
		return nil, fmt.Errorf("unexpected envelope type: %v", envType)
	}
}

// handlePlaintextContent processes a PLAINTEXT_CONTENT envelope, which contains
// a DecryptionErrorMessage (retry receipt) from a peer who couldn't decrypt our message.
func (r *Receiver) handlePlaintextContent(ctx context.Context, content []byte, senderACI string, senderDevice uint32) (*Message, error) {
	logf(r.logger, "handling PLAINTEXT_CONTENT from=%s device=%d", senderACI, senderDevice)

	// Deserialize PlaintextContent to extract the body.
	pc, err := libsignal.DeserializePlaintextContent(content)
	if err != nil {
		return nil, fmt.Errorf("plaintext content deserialize: %w", err)
	}
	defer pc.Destroy()

	body, err := pc.Body()
	if err != nil {
		return nil, fmt.Errorf("plaintext content body: %w", err)
	}

	// Extract DecryptionErrorMessage from the serialized Content body.
	dem, err := libsignal.ExtractDecryptionErrorFromContent(body)
	if err != nil {
		return nil, fmt.Errorf("extract decryption error: %w", err)
	}
	defer dem.Destroy()

	return r.processRetryReceipt(ctx, dem, senderACI, senderDevice)
}

// handleDecryptionErrorBytes processes a serialized DecryptionErrorMessage
// received inside a Content proto (field 8).
func (r *Receiver) handleDecryptionErrorBytes(ctx context.Context, demBytes []byte, senderACI string, senderDevice uint32) (*Message, error) {
	dem, err := libsignal.DeserializeDecryptionErrorMessage(demBytes)
	if err != nil {
		return nil, fmt.Errorf("deserialize DEM: %w", err)
	}
	defer dem.Destroy()

	return r.processRetryReceipt(ctx, dem, senderACI, senderDevice)
}

func (r *Receiver) recordDelivery(id string, device uint32, receipt *proto.ReceiptMessage) {
	if r.delivered == nil || receipt == nil || receipt.GetType() != proto.ReceiptMessage_DELIVERY {
		return
	}
	if err := r.delivered(id, device, receipt.Timestamp); err != nil {
		logf(r.logger, "clear delivered messages: %v", err)
	}
}

// A receipt for an earlier session must not invalidate a newer session.
// Sender-key retries carry no ratchet key and must not reset direct sessions.
func (r *Receiver) processRetryReceipt(ctx context.Context, dem *libsignal.DecryptionErrorMessage, senderACI string, senderDevice uint32) (*Message, error) {
	device, err := dem.DeviceID()
	if err != nil || int(device) != r.localDeviceID || senderACI == "" || senderDevice == 0 || senderDevice > 127 {
		return nil, err
	}
	if blocked, err := r.blocked(senderACI, &proto.Content{}); err != nil || blocked {
		return nil, err
	}
	ts, err := dem.Timestamp()
	if err != nil || ts == 0 {
		return nil, err
	}
	key, err := dem.RatchetKey()
	if err != nil {
		return nil, err
	}
	if key != nil {
		defer key.Destroy()
	}
	if err := r.handleRetryReceipt(ctx, senderACI, senderDevice, ts, key); err != nil {
		logf(r.logger, "handle retry receipt error: %v", err)
	}
	return nil, nil
}

// sendRetryReceiptAsync sends a retry receipt to the sender in a fire-and-forget
// goroutine. Errors are logged but don't block message processing.
func (r *Receiver) sendRetryReceiptAsync(ctx context.Context, senderACI string, senderDevice uint32, innerContent []byte, msgType uint8, timestamp uint64) {
	logf(r.logger, "sending retry receipt to=%s device=%d timestamp=%d", senderACI, senderDevice, timestamp)
	go func() {
		if err := r.sendRetryReceipt(ctx, senderACI, senderDevice, innerContent, msgType, timestamp); err != nil {
			logf(r.logger, "retry receipt send error: %v", err)
		} else {
			logf(r.logger, "retry receipt sent to=%s device=%d", senderACI, senderDevice)
		}
	}()
}

// handleContactSync downloads the contact attachment, parses the contact stream, and saves contacts.
func (r *Receiver) handleContactSync(ctx context.Context, contacts *proto.SyncMessage_Contacts) error {
	blob := contacts.GetBlob()
	if blob == nil {
		return fmt.Errorf("contact sync: no attachment blob")
	}

	logf(r.logger, "downloading contact sync attachment (cdnId=%d cdnKey=%s cdnNumber=%d size=%d)",
		blob.GetCdnId(), blob.GetCdnKey(), blob.GetCdnNumber(), blob.GetSize())

	data, err := downloadAttachment(ctx, blob, r.httpTransport)
	if err != nil {
		return fmt.Errorf("contact sync: download: %w", err)
	}

	parsed, err := parseContactStream(data)
	if err != nil {
		return fmt.Errorf("contact sync: parse: %w", err)
	}

	var storeContacts []*store.Contact
	for _, cd := range parsed {
		aci := serviceID(cd.AciBinary, cd.GetAci())
		if aci == "" {
			continue
		}
		if r.ignoreAvatars {
			cd.image = nil
		}
		storeContacts = append(storeContacts, &store.Contact{
			ACI:           aci,
			Number:        cd.GetNumber(),
			Avatar:        cd.image,
			Name:          cd.GetName(),
			Expiration:    cd.GetExpireTimer(),
			ExpireVersion: cd.GetExpireTimerVersion(),
		})
	}

	if err := r.dataStore.SaveContacts(storeContacts); err != nil {
		return fmt.Errorf("contact sync: save: %w", err)
	}

	logf(r.logger, "contact sync complete: saved %d contacts", len(storeContacts))
	return nil
}

// populateContactInfo fills SenderNumber/SenderName/SyncToNumber/SyncToName from the contact store.
// If a contact has a profile key but no cached name, it fetches the profile from the server.
// For the local account (sync messages from own devices), falls back to the account table.
func (r *Receiver) populateContactInfo(ctx context.Context, msg *Message) {
	if c, _ := r.dataStore.GetContactByACI(msg.Sender); c != nil {
		msg.SenderNumber = c.Number
		msg.SenderName = c.Name
		// If we have profile key but no name, try fetching from server
		if msg.SenderName == "" && len(c.ProfileKey) == 32 {
			name := r.fetchAndCacheProfileName(ctx, msg.Sender, c.ProfileKey)
			if name != "" {
				msg.SenderName = name
			}
		}
	}
	// Fallback for local account: use account table for number and profile key.
	// Handles both cases: contact not found, or contact found without name/profile key.
	if msg.Sender == r.localACI && (msg.SenderNumber == "" || msg.SenderName == "") {
		if acct, _ := r.dataStore.LoadAccount(); acct != nil {
			if msg.SenderNumber == "" {
				msg.SenderNumber = acct.Number
			}
			if msg.SenderName == "" && len(acct.ProfileKey) == 32 {
				msg.SenderName = r.fetchAndCacheProfileName(ctx, msg.Sender, acct.ProfileKey)
			}
		}
	}
	if msg.SyncTo != "" {
		if c, _ := r.dataStore.GetContactByACI(msg.SyncTo); c != nil {
			msg.SyncToNumber = c.Number
			msg.SyncToName = c.Name
			// If we have profile key but no name, try fetching from server
			if msg.SyncToName == "" && len(c.ProfileKey) == 32 {
				name := r.fetchAndCacheProfileName(ctx, msg.SyncTo, c.ProfileKey)
				if name != "" {
					msg.SyncToName = name
				}
			}
		}
	}
}

// fetchAndCacheProfileName is fetchProfileName for callers that can do without
// a name. It logs errors and returns an empty string on failure.
func (r *Receiver) fetchAndCacheProfileName(ctx context.Context, aci string, profileKey []byte) string {
	name, err := r.fetchProfileName(ctx, aci, profileKey)
	if err != nil {
		logf(r.logger, "failed to fetch profile name for %s: %v", aci, err)
	}
	return name
}

// fetchProfileName fetches a user's profile from the server, decrypts the name
// and caches it in the contact store. The name is empty if the profile has none.
func (r *Receiver) fetchProfileName(ctx context.Context, aci string, profileKey []byte) (string, error) {
	logf(r.logger, "fetching profile for %s", aci)
	profile, err := r.getProfile(ctx, aci, profileKey)
	if err != nil {
		return "", err
	}
	if profile.Name == "" {
		return "", nil
	}
	cipher, err := signalcrypto.NewProfileCipher(profileKey)
	if err != nil {
		return "", fmt.Errorf("create profile cipher: %w", err)
	}
	nameBytes, err := base64.StdEncoding.DecodeString(profile.Name)
	if err != nil {
		return "", fmt.Errorf("decode profile name: %w", err)
	}
	name, err := cipher.DecryptString(nameBytes)
	if err != nil {
		return "", fmt.Errorf("decrypt profile name: %w", err)
	}
	if name == "" {
		return "", nil
	}
	if contact, _ := r.dataStore.GetContactByACI(aci); contact != nil {
		contact.Name = name
		if err := r.dataStore.SaveContact(contact); err != nil {
			logf(r.logger, "failed to cache profile name: %v", err)
		}
	}
	return name, nil
}

// saveContactProfileKey stores or updates a contact's profile key.
// This is needed for sealed sender - we derive the unidentified access key from it.
func (r *Receiver) saveContactProfileKey(aci string, profileKey []byte) error {
	// Get existing contact or create new one
	contact, err := r.dataStore.GetContactByACI(aci)
	if err != nil {
		return err
	}
	if contact == nil {
		contact = &store.Contact{ACI: aci}
	}

	// Only update if we don't have a profile key or it changed
	if len(contact.ProfileKey) == 0 || !bytes.Equal(contact.ProfileKey, profileKey) {
		contact.ProfileKey = profileKey
		if err := r.dataStore.SaveContact(contact); err != nil {
			return err
		}
		logf(r.logger, "saved profile key for %s", aci)
	}
	return nil
}

// processSenderKeyDistribution processes a sender key distribution message,
// storing the sender key for later use in decrypting group messages.
func (r *Receiver) processSenderKeyDistribution(senderACI string, senderDevice uint32, skdmBytes []byte) error {
	logf(r.logger, "processing sender key distribution from=%s device=%d len=%d", senderACI, senderDevice, len(skdmBytes))

	// Deserialize the distribution message
	skdm, err := libsignal.DeserializeSenderKeyDistributionMessage(skdmBytes)
	if err != nil {
		return fmt.Errorf("deserialize SKDM: %w", err)
	}
	defer skdm.Destroy()

	// Create the sender address
	addr, err := libsignal.NewAddress(senderACI, senderDevice)
	if err != nil {
		return fmt.Errorf("create address: %w", err)
	}
	defer addr.Destroy()

	// Process the distribution message - this stores the sender key in the store
	if err := libsignal.ProcessSenderKeyDistributionMessage(addr, skdm, r.cryptoStore); err != nil {
		return fmt.Errorf("process SKDM: %w", err)
	}

	logf(r.logger, "stored sender key from=%s device=%d", senderACI, senderDevice)
	return nil
}

// populateGroupInfo extracts group info from a master key and populates the message.
// It also stores/updates the group in the database for future reference.
func (r *Receiver) populateGroupInfo(msg *Message, masterKeyBytes []byte, revision int) {
	if len(masterKeyBytes) != 32 {
		return
	}

	// Convert to GroupMasterKey
	var masterKey libsignal.GroupMasterKey
	copy(masterKey[:], masterKeyBytes)

	// Derive group identifier
	groupID, err := libsignal.GroupIdentifierFromMasterKey(masterKey)
	if err != nil {
		logf(r.logger, "failed to derive group identifier: %v", err)
		return
	}

	msg.GroupID = groupID.String()
	logf(r.logger, "group message groupID=%s revision=%d", msg.GroupID, revision)

	// Check if we have this group stored
	existing, err := r.dataStore.GetGroup(msg.GroupID)
	if err != nil {
		logf(r.logger, "failed to get group: %v", err)
	}

	if existing != nil {
		// Use cached name
		msg.GroupName = existing.Name
		// Update revision if newer
		if revision > existing.Revision {
			existing.Revision = revision
			if err := r.dataStore.SaveGroup(existing); err != nil {
				logf(r.logger, "failed to update group revision: %v", err)
			}
		}
		// Fetch name if not yet known
		if existing.Name == "" {
			r.fetchGroupName(existing)
			msg.GroupName = existing.Name
		}
	} else {
		// Store new group
		newGroup := &store.Group{
			GroupID:   msg.GroupID,
			MasterKey: masterKeyBytes,
			Revision:  revision,
		}
		if err := r.dataStore.SaveGroup(newGroup); err != nil {
			logf(r.logger, "failed to save group: %v", err)
		} else {
			logf(r.logger, "stored new group groupID=%s", msg.GroupID)
			r.fetchGroupName(newGroup)
			msg.GroupName = newGroup.Name
		}
	}
}

// fetchGroupName fetches the group name from the Groups V2 API and updates the group in the store.
func (r *Receiver) fetchGroupName(group *store.Group) {
	if err := r.fetchGroupDetails(context.Background(), group); err != nil {
		logf(r.logger, "failed to fetch group name for %s: %v", group.GroupID, err)
		return
	}
	if group.Name != "" {
		logf(r.logger, "fetched group name for %s: %q", group.GroupID, group.Name)
		if err := r.dataStore.SaveGroup(group); err != nil {
			logf(r.logger, "failed to save group name: %v", err)
		}
	}
}

// logf logs a formatted message if the logger is non-nil.
func logf(logger *log.Logger, format string, args ...any) {
	if logger != nil {
		logger.Printf(format, args...)
	}
}

// stripPadding removes Signal transport padding from decrypted plaintext.
// The padding format is: [content] [0x80] [0x00...] padded to 80-byte blocks.
func stripPadding(data []byte) []byte {
	for i, d := range slices.Backward(data) {
		if d == 0x80 {
			return data[:i]
		}
		if d != 0x00 {
			break
		}
	}
	return data // malformed padding, return as-is
}

// buildWebSocketHeaders constructs the HTTP headers for the authenticated WebSocket.
func buildWebSocketHeaders(auth BasicAuth) http.Header {
	h := http.Header{}
	h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString(
		[]byte(auth.Username+":"+auth.Password)))
	h.Set("X-Signal-Agent", "signal-go")
	h.Set("X-Signal-Receive-Stories", "false")
	return h
}

func (r *Receiver) updateTimer(id string, dm *proto.DataMessage) error {
	if id == "" || dm.GroupV2 != nil || dm.ExpireTimer == nil || dm.ExpireTimerVersion == nil {
		return nil
	}
	if dm.GetExpireTimer() == 0 && dm.GetFlags()&uint32(proto.DataMessage_EXPIRATION_TIMER_UPDATE) == 0 {
		return nil
	}
	return r.dataStore.SaveContactTimer(id, dm.GetExpireTimer(), dm.GetExpireTimerVersion())
}
