package signalservice

import (
	"context"
	"encoding/base64"
	"fmt"
	"log"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

// Sender handles encrypting and delivering Signal messages. It operates
// against store interfaces and uses callbacks for HTTP operations.
type Sender struct {
	retryGroupID                       []byte // set only when individually resending group content
	remember                           func(*outgoingMessageList)
	needsSync                          *bool
	plaintext                          *libsignal.PlaintextContent // sent instead of encrypted content
	online, nonUrgent, implicit, story bool
	dataStore                          senderDataStore
	cryptoStore                        senderCryptoStore
	logger                             *log.Logger
	debugDir                           string
	localACI                           string
	localDeviceID                      int

	// Callbacks for HTTP operations (provided by Service).
	getPreKeys           func(ctx context.Context, recipient string, deviceID int) (*PreKeyResponse, error)
	sendHTTPMessage      func(ctx context.Context, destination string, msg *outgoingMessageList) error
	sendSealedHTTPMsg    func(ctx context.Context, destination string, msg *outgoingMessageList, accessKey []byte) error
	getSenderCertificate func(ctx context.Context) ([]byte, error)
}

// buildDataMessageContent builds a Content protobuf containing a DataMessage with the given
// text, timestamp, profile key, and optionally a PNI signature. Returns the marshalled bytes.
func (snd *Sender) buildDataMessageContent(text string, timestamp uint64) ([]byte, error) {
	content := &proto.Content{DataMessage: &proto.DataMessage{Body: &text}}
	if err := snd.prepareMessage(content, timestamp); err != nil {
		return nil, err
	}
	return pb.Marshal(content)
}

func (snd *Sender) prepareMessage(content *proto.Content, timestamp uint64) error {
	acct, err := snd.dataStore.LoadAccount()
	if err != nil {
		return fmt.Errorf("sender: load account: %w", err)
	}
	if acct == nil {
		prepareData(dataMessage(content), timestamp, nil)
		return nil
	}
	prepareData(dataMessage(content), timestamp, acct.ProfileKey)
	// Include PNI signature to help recipients link our ACI and PNI identities.
	pniSig, err := snd.createPniSignatureMessage(acct)
	if err != nil {
		logf(snd.logger, "sender: failed to create PNI signature (continuing without): %v", err)
	} else if pniSig != nil {
		content.PniSignatureMessage = pniSig
		logf(snd.logger, "sender: including PNI signature in message")
	}

	return nil
}

func (snd *Sender) sendTextMessage(ctx context.Context, recipient string, text string) error {
	timestamp := uint64(time.Now().UnixMilli())

	contentBytes, err := snd.buildDataMessageContent(text, timestamp)
	if err != nil {
		return err
	}

	dumpContent(snd.debugDir, "send", recipient, timestamp, contentBytes, snd.logger)

	return snd.sendWithSealedFallback(ctx, recipient, contentBytes, timestamp)
}

// sendWithSealedFallback attempts sealed sender first, falling back to unsealed.
// Fallback chain: sealed with derived key → 401 → sealed with unrestricted key → 401 → unsealed.
// The timestamp must match the DataMessage timestamp inside contentBytes — Signal clients
// reject messages where the envelope timestamp differs from the DataMessage timestamp.
// Matches Signal-Android's SealedSenderAccess.switchToFallback behavior.
func (snd *Sender) sendWithSealedFallback(ctx context.Context, recipient string, contentBytes []byte, timestamp uint64) error {
	// Skip sealed sender for send-to-self or when no certificate callback is available.
	if recipient == snd.localACI || snd.getSenderCertificate == nil {
		return snd.sendEncryptedMessageWithTimestamp(ctx, recipient, contentBytes, timestamp)
	}

	senderCertBytes, err := snd.getSenderCertificate(ctx)
	if err != nil {
		logf(snd.logger, "sealed sender: cert unavailable, falling back to unsealed: %v", err)
		return snd.sendEncryptedMessageWithTimestamp(ctx, recipient, contentBytes, timestamp)
	}

	senderCert, err := libsignal.DeserializeSenderCertificate(senderCertBytes)
	if err != nil {
		logf(snd.logger, "sealed sender: cert deserialize failed, falling back to unsealed: %v", err)
		return snd.sendEncryptedMessageWithTimestamp(ctx, recipient, contentBytes, timestamp)
	}
	defer senderCert.Destroy()

	accessKey, isDerived := resolveAccessKey(snd.dataStore, recipient)

	// Attempt 1: sealed sender with resolved access key.
	logf(snd.logger, "sealed sender: attempting with %s key", map[bool]string{true: "derived", false: "unrestricted"}[isDerived])
	err = snd.sendSealedEncryptedWithTimestamp(ctx, recipient, contentBytes, senderCert, accessKey, timestamp)
	if err == nil {
		return nil
	}

	// On 401 with derived key → try unrestricted key.
	if isAccessKeyRejected(err) && isDerived {
		logf(snd.logger, "sealed sender: derived key rejected, retrying with unrestricted key")
		err = snd.sendSealedEncryptedWithTimestamp(ctx, recipient, contentBytes, senderCert, unrestrictedKey[:], timestamp)
		if err == nil {
			return nil
		}
	}

	// On 401 → fall back to unsealed.
	if isAccessKeyRejected(err) {
		logf(snd.logger, "sealed sender: access key rejected, falling back to unsealed")
		return snd.sendEncryptedMessageWithTimestamp(ctx, recipient, contentBytes, timestamp)
	}

	return err
}

// createPniSignatureMessage creates a PniSignatureMessage that proves our ACI and PNI
// identities belong to the same account. The PNI identity key signs the ACI public key.
func (snd *Sender) createPniSignatureMessage(acct *store.Account) (*proto.PniSignatureMessage, error) {
	if acct == nil || acct.PNI == "" {
		return nil, nil // No PNI available
	}

	// Get ACI identity public key.
	aciPriv, err := snd.cryptoStore.GetIdentityKeyPair()
	if err != nil {
		return nil, fmt.Errorf("get ACI identity: %w", err)
	}
	defer aciPriv.Destroy()
	aciPub, err := aciPriv.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("derive ACI public key: %w", err)
	}
	defer aciPub.Destroy()

	// Get PNI identity key pair.
	pniPriv, err := snd.dataStore.GetPNIIdentityKeyPair()
	if err != nil {
		return nil, fmt.Errorf("get PNI identity: %w", err)
	}
	defer pniPriv.Destroy()
	pniPub, err := pniPriv.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("derive PNI public key: %w", err)
	}
	defer pniPub.Destroy()

	// Create IdentityKeyPair for signing.
	pniKeyPair := &libsignal.IdentityKeyPair{
		PublicKey:  pniPub,
		PrivateKey: pniPriv,
	}

	// Sign ACI public key with PNI identity.
	signature, err := pniKeyPair.SignAlternateIdentity(aciPub)
	if err != nil {
		return nil, fmt.Errorf("sign alternate identity: %w", err)
	}

	// Parse PNI UUID to bytes (16 bytes).
	pni, err := uuid.Parse(acct.PNI)
	if err != nil {
		return nil, fmt.Errorf("parse PNI UUID: %w", err)
	}

	return &proto.PniSignatureMessage{
		Pni:       pni[:],
		Signature: signature,
	}, nil
}

// sendSealedEncrypted encrypts content with sealed sender and sends it.
// Handles 409 (device mismatch) and 410 (stale sessions) with retry.
func (snd *Sender) sendSealedEncrypted(ctx context.Context, recipient string,
	contentBytes []byte, senderCert *libsignal.SenderCertificate, accessKey []byte,
) error {
	return snd.sendSealedEncryptedWithTimestamp(ctx, recipient, contentBytes, senderCert, accessKey, 0)
}

// sendSealedEncryptedWithTimestamp is like sendSealedEncrypted but uses an explicit
// envelope timestamp. When ts is 0, a fresh timestamp is generated.
// The envelope timestamp must match the DataMessage timestamp or Signal clients reject the message.
func (snd *Sender) sendSealedEncryptedWithTimestamp(ctx context.Context, recipient string,
	contentBytes []byte, senderCert *libsignal.SenderCertificate, accessKey []byte,
	ts uint64,
) error {
	paddedContent := padMessage(contentBytes)

	if ts == 0 {
		ts = uint64(time.Now().UnixMilli())
	}

	deviceIDs, _ := snd.initialDevices(recipient, false)

	return snd.withDeviceRetry(recipient, deviceIDs, 0, func(devices []int) error {
		return snd.trySendSealed(ctx, recipient, paddedContent, senderCert, accessKey, devices, ts)
	})
}

// encrypt encrypts the content, or wraps the plaintext of a retry receipt.
func (snd *Sender) encrypt(content []byte, addr, local *libsignal.Address, identity libsignal.IdentityKeyStore, now time.Time) (*libsignal.CiphertextMessage, error) {
	if snd.plaintext != nil {
		return libsignal.CiphertextMessageFromPlaintextContent(snd.plaintext)
	}
	return libsignal.Encrypt(content, addr, local, snd.cryptoStore, identity, now)
}

// loadSendSession returns the session for the address, or nil if a new one is
// needed. A record with only archived states cannot send.
func loadSendSession(st libsignal.SessionStore, addr *libsignal.Address) (*libsignal.SessionRecord, error) {
	session, err := st.LoadSession(addr)
	if session == nil || err != nil {
		return nil, err
	}
	if usable, err := session.HasUsableSenderChain(time.Now()); err != nil || !usable {
		session.Destroy()
		return nil, err
	}
	return session, nil
}

// trySendSealed encrypts and sends sealed sender messages to the given devices.
func (snd *Sender) trySendSealed(ctx context.Context, recipient string,
	paddedContent []byte, senderCert *libsignal.SenderCertificate, accessKey []byte,
	deviceIDs []int, timestamp uint64,
) error {
	local, err := libsignal.NewAddress(snd.localACI, uint32(snd.localDeviceID))
	if err != nil {
		return fmt.Errorf("local address: %w", err)
	}
	defer local.Destroy()
	now := time.Now()

	var messages []outgoingMessage

	for _, deviceID := range deviceIDs {
		addr, err := libsignal.NewAddress(recipient, uint32(deviceID))
		if err != nil {
			return fmt.Errorf("sealed sender: create address: %w", err)
		}

		// Establish session if needed
		session, err := loadSendSession(snd.cryptoStore, addr)
		if err != nil {
			addr.Destroy()
			return fmt.Errorf("sealed sender: load session: %w", err)
		}

		var registrationID int

		if session == nil {
			// Fetch pre-keys and establish session
			preKeyResp, err := snd.getPreKeys(ctx, recipient, deviceID)
			if err != nil {
				addr.Destroy()
				return fmt.Errorf("sealed sender: get pre-keys: %w", err)
			}
			if len(preKeyResp.Devices) == 0 {
				addr.Destroy()
				return fmt.Errorf("sealed sender: no devices in pre-key response")
			}

			dev := preKeyResp.Devices[0]
			registrationID = dev.RegistrationID

			bundle, err := buildPreKeyBundle(preKeyResp.IdentityKey, dev)
			if err != nil {
				addr.Destroy()
				return fmt.Errorf("sealed sender: build pre-key bundle: %w", err)
			}

			if err := libsignal.ProcessPreKeyBundle(bundle, addr, local, snd.cryptoStore, snd.cryptoStore, now); err != nil {
				bundle.Destroy()
				addr.Destroy()
				return fmt.Errorf("sealed sender: process pre-key bundle: %w", err)
			}
			bundle.Destroy()
		} else {
			regID, err := session.RemoteRegistrationID()
			session.Destroy()
			if err != nil {
				addr.Destroy()
				return fmt.Errorf("sealed sender: get registration id: %w", err)
			}
			registrationID = int(regID)
		}

		// Encrypt the inner message
		ciphertext, err := snd.encrypt(paddedContent, addr, local, snd.cryptoStore, now)
		if err != nil {
			addr.Destroy()
			return fmt.Errorf("sealed sender: encrypt: %w", err)
		}

		// Capture ciphertext type before destroying (for diagnostics)
		innerType, _ := ciphertext.Type()

		// Create USMC wrapping the encrypted message with sender certificate
		usmc, err := libsignal.NewUnidentifiedSenderMessageContent(
			ciphertext,
			senderCert,
			snd.contentHint(),
			snd.retryGroupID,
		)
		ciphertext.Destroy()
		if err != nil {
			addr.Destroy()
			return fmt.Errorf("sealed sender: create USMC: %w", err)
		}

		// Seal the message (encrypt outer layer with recipient's identity key)
		sealed, err := libsignal.SealedSenderEncrypt(addr, usmc, snd.cryptoStore)
		usmc.Destroy()
		addr.Destroy()
		if err != nil {
			return fmt.Errorf("sealed sender: seal: %w", err)
		}

		messages = append(messages, outgoingMessage{
			Type:                      proto.Envelope_UNIDENTIFIED_SENDER,
			DestinationDeviceID:       deviceID,
			DestinationRegistrationID: registrationID,
			Content:                   base64.StdEncoding.EncodeToString(sealed),
		})

		logf(snd.logger, "sealed sender: prepared message for device %d (inner type=%d, PreKey=%v)", deviceID, innerType, innerType == libsignal.CiphertextMessageTypePreKey)
	}

	// Send via sealed sender endpoint
	msgList := &outgoingMessageList{
		story:       snd.story,
		needsSync:   snd.needsSync,
		Destination: recipient,
		Timestamp:   timestamp,
		Messages:    messages,
		Urgent:      !snd.nonUrgent,
		Online:      snd.online,
	}

	logf(snd.logger, "sealed sender: sending to %s (%d devices)", recipient, len(messages))

	sendErr := snd.sendSealedHTTPMsg(ctx, recipient, msgList, accessKey)
	if sendErr == nil && snd.remember != nil {
		snd.remember(msgList)
	}
	return sendErr
}

// envelopeTypeForCiphertext maps libsignal CiphertextMessage types to Signal
// server envelope types. These are different numbering schemes:
//
//	libsignal Whisper (2) → Envelope CIPHERTEXT (1)
//	libsignal PreKey  (3) → Envelope PREKEY_BUNDLE (3)
//	libsignal Plaintext (8) → Envelope PLAINTEXT_CONTENT (8)
func envelopeTypeForCiphertext(ciphertextType uint8) proto.Envelope_Type {
	switch ciphertextType {
	case libsignal.CiphertextMessageTypeWhisper:
		return proto.Envelope_CIPHERTEXT
	case libsignal.CiphertextMessageTypePreKey:
		return proto.Envelope_PREKEY_BUNDLE
	case libsignal.CiphertextMessageTypePlaintext:
		return proto.Envelope_PLAINTEXT_CONTENT
	case libsignal.CiphertextMessageTypeSenderKey:
		return proto.Envelope_SENDERKEY_MESSAGE
	default:
		return proto.Envelope_Type(ciphertextType)
	}
}

const paddingBlockSize = 80

// padMessage adds Signal transport padding to a message body.
// Format: [content] [0x80] [0x00...] padded to 80-byte blocks.
// This matches Signal-Android's PushTransportDetails.getPaddedMessageBody().
func padMessage(messageBody []byte) []byte {
	// Calculate padded length. The +1 -1 accounts for the cipher's own padding.
	paddedLen := getPaddedMessageLength(len(messageBody)+1) - 1
	padded := make([]byte, paddedLen)
	copy(padded, messageBody)
	padded[len(messageBody)] = 0x80
	return padded
}

func getPaddedMessageLength(messageLength int) int {
	messageLengthWithTerminator := messageLength + 1
	messagePartCount := messageLengthWithTerminator / paddingBlockSize
	if messageLengthWithTerminator%paddingBlockSize != 0 {
		messagePartCount++
	}
	return messagePartCount * paddingBlockSize
}

// buildPreKeyBundle constructs a libsignal PreKeyBundle from server response data.
func buildPreKeyBundle(identityKeyB64 string, dev PreKeyDeviceInfo) (*libsignal.PreKeyBundle, error) {
	identityKeyBytes, err := base64.RawStdEncoding.DecodeString(identityKeyB64)
	if err != nil {
		return nil, fmt.Errorf("decode identity key: %w", err)
	}
	identityKey, err := libsignal.DeserializePublicKey(identityKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("deserialize identity key: %w", err)
	}
	defer identityKey.Destroy()

	if dev.SignedPreKey == nil {
		return nil, fmt.Errorf("missing signed pre-key")
	}

	spkBytes, err := base64.RawStdEncoding.DecodeString(dev.SignedPreKey.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("decode signed pre-key: %w", err)
	}
	spk, err := libsignal.DeserializePublicKey(spkBytes)
	if err != nil {
		return nil, fmt.Errorf("deserialize signed pre-key: %w", err)
	}
	defer spk.Destroy()

	spkSig, err := base64.RawStdEncoding.DecodeString(dev.SignedPreKey.Signature)
	if err != nil {
		return nil, fmt.Errorf("decode signed pre-key signature: %w", err)
	}

	// One-time pre-key (optional). Only use if both key and ID are valid.
	// KeyID=0 means "no pre-key" even if the struct is present.
	var preKey *libsignal.PublicKey
	preKeyID := uint32(math.MaxUint32)
	if dev.PreKey != nil && dev.PreKey.KeyID > 0 && dev.PreKey.PublicKey != "" {
		pkBytes, err := base64.RawStdEncoding.DecodeString(dev.PreKey.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("decode pre-key: %w", err)
		}
		preKey, err = libsignal.DeserializePublicKey(pkBytes)
		if err != nil {
			return nil, fmt.Errorf("deserialize pre-key: %w", err)
		}
		defer preKey.Destroy()
		preKeyID = uint32(dev.PreKey.KeyID)
	}

	// Kyber pre-key (optional). Only use if both key and ID are valid.
	var kyberPub *libsignal.KyberPublicKey
	kyberPreKeyID := uint32(math.MaxUint32)
	var kyberSig []byte
	if dev.PqPreKey != nil && dev.PqPreKey.KeyID > 0 && dev.PqPreKey.PublicKey != "" {
		kpkBytes, err := base64.RawStdEncoding.DecodeString(dev.PqPreKey.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("decode kyber pre-key: %w", err)
		}
		kyberPub, err = libsignal.DeserializeKyberPublicKey(kpkBytes)
		if err != nil {
			return nil, fmt.Errorf("deserialize kyber pre-key: %w", err)
		}
		defer kyberPub.Destroy()
		kyberPreKeyID = uint32(dev.PqPreKey.KeyID)
		kyberSig, err = base64.RawStdEncoding.DecodeString(dev.PqPreKey.Signature)
		if err != nil {
			return nil, fmt.Errorf("decode kyber pre-key signature: %w", err)
		}
	}

	return libsignal.NewPreKeyBundle(
		uint32(dev.RegistrationID),
		uint32(dev.DeviceID),
		preKeyID, preKey,
		uint32(dev.SignedPreKey.KeyID), spk, spkSig,
		identityKey,
		kyberPreKeyID, kyberPub, kyberSig,
	)
}
