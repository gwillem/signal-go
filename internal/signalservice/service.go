package signalservice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
)

// Service provides high-level access to the Signal API.
// It owns the transport, store, and authentication credentials.
type Service struct {
	sendLog        bool
	numberChanged  func(string)
	ignoreAvatars  bool
	receiveStories bool
	transport      *Transport
	store          *store.Store
	sender         *Sender
	groupSender    *GroupSender
	auth           BasicAuth
	localACI       string
	localDeviceID  int
	wsURL          string
	httpTransport  http.RoundTripper
	logger         *log.Logger
	debugDir       string
	receiving      atomic.Bool // guards against concurrent receiveMessages calls
}

// ServiceConfig holds configuration for creating a Service.
type ServiceConfig struct {
	SendLog        bool
	NumberChanged  func(string)
	ReceiveStories bool
	IgnoreAvatars  bool
	APIURL         string
	WSURL          string
	HTTPTransport  http.RoundTripper
	Store          *store.Store
	Auth           BasicAuth
	LocalACI       string
	LocalDeviceID  int
	Logger         *log.Logger
	DebugDir       string
}

// NewService creates a new Signal API service.
func NewService(cfg ServiceConfig) *Service {
	s := &Service{
		sendLog:        cfg.SendLog,
		numberChanged:  cfg.NumberChanged,
		receiveStories: cfg.ReceiveStories, ignoreAvatars: cfg.IgnoreAvatars,
		transport:     NewTransport(cfg.APIURL, cfg.HTTPTransport, cfg.Logger),
		store:         cfg.Store,
		auth:          cfg.Auth,
		localACI:      cfg.LocalACI,
		localDeviceID: cfg.LocalDeviceID,
		wsURL:         cfg.WSURL,
		httpTransport: cfg.HTTPTransport,
		logger:        cfg.Logger,
		debugDir:      cfg.DebugDir,
	}
	s.sender = &Sender{
		dataStore:     cfg.Store,
		cryptoStore:   cfg.Store,
		logger:        cfg.Logger,
		debugDir:      cfg.DebugDir,
		localACI:      cfg.LocalACI,
		localDeviceID: cfg.LocalDeviceID,
	}
	// Wire HTTP callbacks after both Service and Sender are constructed.
	s.sender.getPreKeys = s.GetPreKeys
	s.sender.sendHTTPMessage = s.SendMessage
	s.sender.sendSealedHTTPMsg = s.SendSealedMessage
	s.sender.getSenderCertificate = s.GetSenderCertificate

	s.groupSender = &GroupSender{
		staging:       s.staging(),
		dataStore:     cfg.Store,
		cryptoStore:   cfg.Store,
		logger:        cfg.Logger,
		localACI:      cfg.LocalACI,
		localDeviceID: cfg.LocalDeviceID,
	}
	// Wire GroupSender callbacks.
	if s.sendLog {
		s.groupSender.remember = s.store.RememberGroupSent
	}
	s.groupSender.getPreKeys = s.GetPreKeys
	s.groupSender.getSenderCertificate = s.GetSenderCertificate
	s.groupSender.sendSealedHTTPMsg = s.SendSealedMessage
	s.groupSender.sendMultiRecipientHTTPMsg = s.SendMultiRecipientMessage
	s.groupSender.fetchGroupDetails = s.FetchGroupDetails
	s.groupSender.sendEncryptedMessage = s.sender.sendEncryptedMessage
	s.groupSender.sendSealedEncrypted = s.sender.sendSealedEncrypted
	s.groupSender.sendEncryptedMessageWithTimestamp = s.sender.sendEncryptedMessageWithTimestamp
	s.groupSender.initialDevices = s.sender.initialDevices
	s.groupSender.withDeviceRetry = s.sender.withDeviceRetry

	return s
}

// --- Keys API ---

// GetPreKeys fetches a recipient's pre-key bundle.
func (s *Service) GetPreKeys(ctx context.Context, destination string, deviceID int) (*PreKeyResponse, error) {
	path := fmt.Sprintf("/v2/keys/%s/%d", destination, deviceID)
	body, status, err := s.transport.Get(ctx, path, &s.auth)
	if err != nil {
		return nil, fmt.Errorf("get pre-keys: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get pre-keys: status %d: %s", status, body)
	}

	var result PreKeyResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("unmarshal pre-keys: %w", err)
	}
	return &result, nil
}

// RefreshPreKeys loads stored pre-keys and re-uploads them to the server.
func (s *Service) RefreshPreKeys(ctx context.Context) error {
	acct, err := s.store.LoadAccount()
	if err != nil {
		return err
	}
	// Imported accounts keep the key IDs of the previous client.
	aciSigned, aciKyber := uint32(1), uint32(1)
	if acct != nil && acct.ACISignedPreKeyID != 0 && acct.ACIKyberPreKeyID != 0 {
		aciSigned, aciKyber = acct.ACISignedPreKeyID, acct.ACIKyberPreKeyID
	}
	if err := s.uploadStoredPreKeys(ctx, "aci", aciSigned, aciKyber); err != nil {
		return fmt.Errorf("refresh ACI pre-keys: %w", err)
	}
	// Number changes and imports replace the initial PNI pre-key pair.
	signed, kyber := uint32(0x01000001), uint32(0x01000001)
	if acct != nil && acct.PNISignedPreKeyID != 0 && acct.PNIKyberPreKeyID != 0 {
		signed, kyber = acct.PNISignedPreKeyID, acct.PNIKyberPreKeyID
	}
	if err := s.uploadStoredPreKeys(ctx, "pni", signed, kyber); err != nil {
		return fmt.Errorf("refresh PNI pre-keys: %w", err)
	}
	return nil
}

// uploadStoredPreKeys loads a signed pre-key and Kyber pre-key from the store,
// converts them to upload entities, and uploads them to the server.
func (s *Service) uploadStoredPreKeys(ctx context.Context, identity string, keyID, kyberID uint32) error {
	spk, err := s.store.LoadSignedPreKey(keyID)
	if err != nil {
		return fmt.Errorf("load signed pre-key %d: %w", keyID, err)
	}
	if spk == nil {
		return fmt.Errorf("signed pre-key %d not found", keyID)
	}
	defer spk.Destroy()

	kpk, err := s.store.LoadKyberPreKey(kyberID)
	if err != nil {
		return fmt.Errorf("load Kyber pre-key %d: %w", kyberID, err)
	}
	if kpk == nil {
		return fmt.Errorf("Kyber pre-key %d not found", kyberID)
	}
	defer kpk.Destroy()

	spkEntity, err := signedPreKeyToEntity(spk)
	if err != nil {
		return fmt.Errorf("convert signed pre-key: %w", err)
	}
	kpkEntity, err := kyberPreKeyToEntity(kpk)
	if err != nil {
		return fmt.Errorf("convert Kyber pre-key: %w", err)
	}

	return s.UploadPreKeys(ctx, identity, &PreKeyUpload{
		SignedPreKey:    spkEntity,
		PqLastResortKey: kpkEntity,
	})
}

// UploadPreKeys uploads pre-keys to the server.
func (s *Service) UploadPreKeys(ctx context.Context, identity string, keys *PreKeyUpload) error {
	body, err := json.Marshal(keys)
	if err != nil {
		return fmt.Errorf("marshal pre-keys: %w", err)
	}

	respBody, status, err := s.transport.Put(ctx, "/v2/keys?identity="+identity, body, &s.auth)
	if err != nil {
		return fmt.Errorf("upload keys: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("upload keys: status %d: %s", status, respBody)
	}
	return nil
}

// --- Messages API ---

// SendMessage sends an encrypted message to a destination.
// Returns *StaleDevicesError for 410 and *MismatchedDevicesError for 409.
func (s *Service) SendMessage(ctx context.Context, destination string, msg *outgoingMessageList) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal message: %w", err)
	}

	respBody, status, err := s.transport.Put(ctx, "/v1/messages/"+destination, body, &s.auth)
	if err != nil {
		return fmt.Errorf("send message: %w", err)
	}

	switch status {
	case http.StatusOK, http.StatusCreated:
		msg.readSyncFlag(respBody)
		return nil
	case http.StatusGone: // 410
		var parsed struct {
			StaleDevices []int `json:"staleDevices"`
		}
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return fmt.Errorf("send message: status 410: %s", respBody)
		}
		return &staleDevicesError{StaleDevices: parsed.StaleDevices}
	case http.StatusConflict: // 409
		var parsed mismatchedDevicesError
		if err := json.Unmarshal(respBody, &parsed); err != nil {
			return fmt.Errorf("send message: status 409: %s", respBody)
		}
		return &parsed
	default:
		return fmt.Errorf("send message: status %d: %s", status, respBody)
	}
}

// SendSealedMessage sends a sealed sender message using unidentified access key.
func (s *Service) SendSealedMessage(ctx context.Context, destination string, msg *outgoingMessageList, accessKey []byte) error {
	body, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal sealed message: %w", err)
	}

	accessKeyB64 := base64.StdEncoding.EncodeToString(accessKey)
	var respBody []byte
	var status int
	if msg.story {
		respBody, status, err = s.transport.Put(ctx, "/v1/messages/"+destination+"?story=true", body, nil)
	} else {
		respBody, status, err = s.transport.PutWithHeader(ctx, "/v1/messages/"+destination, body, "Unidentified-Access-Key", accessKeyB64)
	}
	if err != nil {
		return fmt.Errorf("send sealed message: %w", err)
	}

	switch status {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted, http.StatusNoContent:
		msg.readSyncFlag(respBody)
		return nil
	case http.StatusConflict: // 409
		var mismatch mismatchedDevicesError
		if err := json.Unmarshal(respBody, &mismatch); err != nil {
			return fmt.Errorf("unmarshal 409: %w", err)
		}
		return &mismatch
	case http.StatusGone: // 410
		var stale staleDevicesError
		if err := json.Unmarshal(respBody, &stale); err != nil {
			return fmt.Errorf("unmarshal 410: %w", err)
		}
		return &stale
	case http.StatusUnauthorized: // 401
		return &accessKeyRejectedError{}
	default:
		return fmt.Errorf("send sealed message: status %d: %s", status, respBody)
	}
}

// SendMultiRecipientMessage sends a multi-recipient sealed sender message (SSv2).
// body is the MRM binary blob from SealedSenderMultiRecipientEncrypt.
// groupSendToken is the full token for the Group-Send-Token header.
func (s *Service) SendMultiRecipientMessage(ctx context.Context, body []byte, groupSendToken []byte, timestamp uint64, story, nonUrgent bool) error {
	path := fmt.Sprintf("/v1/messages/multi_recipient?ts=%d&online=false&urgent=%t&story=%t", timestamp, !story && !nonUrgent, story)

	headers := map[string]string{
		"Content-Type": "application/vnd.signal-messenger.mrm",
	}
	if !story {
		headers["Group-Send-Token"] = base64.StdEncoding.EncodeToString(groupSendToken)
	}

	respBody, status, err := s.transport.PutBinary(ctx, path, body, headers)
	if err != nil {
		return fmt.Errorf("send multi-recipient message: %w", err)
	}

	switch status {
	case http.StatusOK, http.StatusCreated, http.StatusAccepted, http.StatusNoContent:
		// Check for uuids404 in the response (recipients the server couldn't deliver to).
		if len(respBody) > 0 {
			var result sendGroupMessageResponse
			if err := json.Unmarshal(respBody, &result); err == nil && len(result.UUIDs404) > 0 {
				logf(s.logger, "multi_recipient: uuids404=%v", result.UUIDs404)
			}
		}
		return nil
	case http.StatusConflict: // 409
		var entries []groupMismatchedDevices
		if err := json.Unmarshal(respBody, &entries); err != nil {
			return fmt.Errorf("send multi-recipient 409: %s", respBody)
		}
		return &groupMismatchedDevicesError{Entries: entries}
	case http.StatusGone: // 410
		var entries []groupStaleDevices
		if err := json.Unmarshal(respBody, &entries); err != nil {
			return fmt.Errorf("send multi-recipient 410: %s", respBody)
		}
		return &groupStaleDevicesError{Entries: entries}
	default:
		return fmt.Errorf("send multi-recipient message: status %d: %s", status, respBody)
	}
}

// --- Account API ---

// GetDevices returns the list of registered devices for this account.
func (s *Service) GetDevices(ctx context.Context) ([]DeviceInfo, error) {
	body, status, err := s.transport.Get(ctx, "/v1/devices/", &s.auth)
	if err != nil {
		return nil, fmt.Errorf("get devices: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get devices: status %d: %s", status, body)
	}

	var result deviceListResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("unmarshal devices: %w", err)
	}
	return result.Devices, nil
}

// SetAccountAttributes updates account attributes on the server.
func (s *Service) SetAccountAttributes(ctx context.Context, attrs *AccountAttributes) error {
	body, err := json.Marshal(attrs)
	if err != nil {
		return fmt.Errorf("marshal attributes: %w", err)
	}

	respBody, status, err := s.transport.Put(ctx, "/v1/accounts/attributes/", body, &s.auth)
	if err != nil {
		return fmt.Errorf("set attributes: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return fmt.Errorf("set attributes: status %d: %s", status, respBody)
	}
	return nil
}

// GetSenderCertificate fetches a sender certificate for sealed sender messages.
func (s *Service) GetSenderCertificate(ctx context.Context) ([]byte, error) {
	body, status, err := s.transport.Get(ctx, "/v1/certificate/delivery", &s.auth)
	if err != nil {
		return nil, fmt.Errorf("get sender certificate: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get sender certificate: status %d: %s", status, body)
	}

	var certResp senderCertificateResponse
	if err := json.Unmarshal(body, &certResp); err != nil {
		return nil, fmt.Errorf("unmarshal sender certificate: %w", err)
	}

	logf(s.logger, "sender cert base64 len=%d", len(certResp.Certificate))

	certBytes, err := decodeBase64(certResp.Certificate)
	if err != nil {
		return nil, fmt.Errorf("decode sender certificate: %w", err)
	}
	return certBytes, nil
}

// decodeBase64 decodes a base64 string (with or without padding).
func decodeBase64(s string) ([]byte, error) {
	// Try standard base64 first, then raw (no padding)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// --- Profile API ---

// ProfileOptions configures which profile fields to update.
type ProfileOptions struct {
	MobileCoinAddress  []byte
	About, AboutEmoji  *string
	Avatar             []byte
	RemoveAvatar       bool
	Name               *string // nil = don't change, non-nil = set to this value
	PhoneNumberSharing *bool   // nil = don't change, non-nil = set to this value
}

// getProfileKeyVersion wraps libsignal's profile key version derivation.
func getProfileKeyVersion(profileKey []byte, aci string) (string, error) {
	return libsignal.ProfileKeyGetVersion(profileKey, aci)
}

// getProfileKeyCommitment wraps libsignal's profile key commitment derivation.
func getProfileKeyCommitment(profileKey []byte, aci string) ([]byte, error) {
	return libsignal.ProfileKeyGetCommitment(profileKey, aci)
}

// GetProfile fetches a user's profile from the server.
func (s *Service) GetProfile(ctx context.Context, aci string, profileKey []byte) (*profileResponse, error) {
	version, err := getProfileKeyVersion(profileKey, aci)
	if err != nil {
		return nil, fmt.Errorf("get profile key version: %w", err)
	}

	path := fmt.Sprintf("/v1/profile/%s/%s", aci, version)
	logf(s.logger, "fetching profile: aci=%s version=%s", aci, version)

	body, status, err := s.transport.Get(ctx, path, &s.auth)
	if err != nil {
		return nil, fmt.Errorf("get profile: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("get profile: status %d: %s", status, body)
	}

	var profile profileResponse
	if err := json.Unmarshal(body, &profile); err != nil {
		return nil, fmt.Errorf("unmarshal profile: %w", err)
	}
	return &profile, nil
}

// ProfileName returns the cached name of a contact, or fetches the profile name
// when only the profile key is known.
func (s *Service) ProfileName(ctx context.Context, aci string) (string, error) {
	c, err := s.store.GetContactByACI(aci)
	if err != nil {
		return "", err
	}
	if c == nil {
		return "", fmt.Errorf("unknown contact %s", aci)
	}
	name := c.Name
	if name == "" && len(c.ProfileKey) == 32 {
		r := &Receiver{dataStore: s.store, logger: s.logger, getProfile: s.GetProfile}
		if name, err = r.fetchProfileName(ctx, aci, c.ProfileKey); err != nil {
			return "", fmt.Errorf("fetch profile name: %w", err)
		}
	}
	if name == "" {
		return "", fmt.Errorf("no profile name available for %s", aci)
	}
	// Profiles separate the given and family name with a null byte.
	return strings.ReplaceAll(name, "\x00", " "), nil
}

// SetProfile updates the user's profile on the server.
func (s *Service) SetProfile(ctx context.Context, aci string, profileKey []byte, opts *ProfileOptions) error {
	cipher, err := signalcrypto.NewProfileCipher(profileKey)
	if err != nil {
		return fmt.Errorf("create profile cipher: %w", err)
	}

	if opts == nil {
		opts = &ProfileOptions{}
	}
	if opts.Avatar != nil && (opts.RemoveAvatar || len(opts.Avatar) == 0 || len(opts.Avatar) > maxAvatar || !strings.HasPrefix(http.DetectContentType(opts.Avatar), "image/")) {
		return fmt.Errorf("invalid profile avatar")
	}
	// The profile endpoint replaces the whole record. Reuse encrypted fields
	// for omitted options rather than clearing names, privacy choices or badges.
	current, err := s.GetProfile(ctx, aci, profileKey)
	if err != nil {
		return fmt.Errorf("load current profile: %w", err)
	}
	decode := func(v string) ([]byte, error) { return base64.RawStdEncoding.DecodeString(strings.TrimRight(v, "=")) }
	field := func(value *string, existing string, length func(string) int) ([]byte, error) {
		if value == nil && existing != "" {
			return decode(existing)
		}
		var text string
		if value != nil {
			text = *value
		}
		return cipher.EncryptString(text, length(text))
	}
	encryptedName, err := field(opts.Name, current.Name, signalcrypto.GetTargetNameLength)
	if err != nil {
		return err
	}
	encryptedAbout, err := field(opts.About, current.About, signalcrypto.GetTargetAboutLength)
	if err != nil {
		return err
	}
	encryptedEmoji, err := field(opts.AboutEmoji, current.AboutEmoji, func(string) int { return 32 })
	if err != nil {
		return err
	}
	var encryptedPhoneSharing []byte
	if opts.PhoneNumberSharing == nil && current.PhoneNumberSharing != "" {
		encryptedPhoneSharing, err = decode(current.PhoneNumberSharing)
	} else {
		encryptedPhoneSharing, err = cipher.EncryptBoolean(opts.PhoneNumberSharing != nil && *opts.PhoneNumberSharing)
	}
	if err != nil {
		return err
	}
	badges := []string{}
	for _, badge := range current.Badges {
		if badge.Visible {
			badges = append(badges, badge.ID)
		}
	}
	version, err := getProfileKeyVersion(profileKey, aci)
	if err != nil {
		return fmt.Errorf("get profile key version: %w", err)
	}

	commitment, err := getProfileKeyCommitment(profileKey, aci)
	if err != nil {
		return fmt.Errorf("get profile key commitment: %w", err)
	}

	payment := current.PaymentAddress
	if opts.MobileCoinAddress != nil {
		key, err := s.store.GetIdentityKeyPair()
		if err != nil {
			return err
		}
		defer key.Destroy()
		payment, err = encryptPaymentAddress(cipher, key, opts.MobileCoinAddress)
		if err != nil {
			return err
		}
	}
	profileWrite := &profileWrite{
		Version:            version,
		Name:               encryptedName,
		About:              encryptedAbout,
		AboutEmoji:         encryptedEmoji,
		PhoneNumberSharing: encryptedPhoneSharing,
		Avatar:             opts.Avatar != nil || (!opts.RemoveAvatar && current.Avatar != ""),
		SameAvatar:         opts.Avatar == nil && !opts.RemoveAvatar,
		PaymentAddress:     payment,
		Commitment:         commitment,
		BadgeIDs:           badges,
	}

	body, err := json.Marshal(profileWrite)
	if err != nil {
		return fmt.Errorf("marshal profile: %w", err)
	}

	logf(s.logger, "setting profile")

	respBody, status, err := s.transport.Put(ctx, "/v1/profile", body, &s.auth)
	if err != nil {
		return fmt.Errorf("set profile: %w", err)
	}
	if status != http.StatusOK {
		return fmt.Errorf("set profile: status %d: %s", status, respBody)
	}

	logf(s.logger, "profile set successfully")
	if opts.Avatar != nil {
		return s.uploadAvatar(ctx, opts.Avatar, respBody, cipher)
	}
	return nil
}

// --- Messaging ---

// SendTextMessage sends a text message to a recipient (ACI UUID or group ID).
// Automatically detects group IDs (64 hex characters) and routes to group send.
func (s *Service) SendTextMessage(ctx context.Context, recipient, text string) error {
	if isGroupID(recipient) {
		return s.SendGroupMessage(ctx, recipient, text)
	}
	return s.SendContent(ctx, recipient, false, &proto.Content{DataMessage: &proto.DataMessage{Body: &text}}, uint64(time.Now().UnixMilli()), false, false)
}

// SendGroupMessage sends a text message to a group.
func (s *Service) SendGroupMessage(ctx context.Context, groupID string, text string) error {
	return s.groupSender.sendGroupMessage(ctx, groupID, text)
}

// --- Sender proxy methods for code that still lives on Service (contactsync) ---

func (s *Service) sendEncryptedMessage(ctx context.Context, recipient string, contentBytes []byte) error {
	return s.sender.sendEncryptedMessage(ctx, recipient, contentBytes)
}

// sendRetryReceipt delegates to sender (used as callback for Receiver).
func (s *Service) sendRetryReceipt(ctx context.Context, senderACI string, senderDevice uint32, content []byte, msgType uint8, timestamp uint64) error {
	return s.sender.sendRetryReceipt(ctx, senderACI, senderDevice, content, msgType, timestamp)
}

// A sender-key retry has no ratchet key and must leave direct sessions intact.
func (s *Service) handleRetryReceipt(ctx context.Context, id string, device uint32, ts uint64, key *libsignal.PublicKey) error {
	if key == nil {
		return s.retryGroupMessages(ctx, id, device, ts)
	}
	archived, err := s.store.ArchiveMatchingSession(id, device, key)
	if err != nil {
		return err
	}
	if s.sendLog {
		data, urgent, err := s.store.SentContent(id, device, ts)
		if err != nil {
			return err
		}
		if data != nil {
			sender := *s.sender
			sender.nonUrgent = !urgent
			return sender.sendWithSealedFallback(ctx, id, data, ts)
		}
	}
	if !archived {
		return nil
	}
	return s.sender.resetSession(ctx, id, device)
}

// isGroupID returns true if s looks like a group ID (64 hex characters = 32 bytes).
func isGroupID(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// A missing or malformed response body cannot turn an accepted send into a
// failure, which would risk a duplicate delivery on retry.
func (msg *outgoingMessageList) readSyncFlag(body []byte) {
	if msg.needsSync == nil {
		return
	}
	var result struct {
		NeedsSync bool `json:"needsSync"`
	}
	if json.Unmarshal(body, &result) == nil && result.NeedsSync {
		*msg.needsSync = true
	}
}
