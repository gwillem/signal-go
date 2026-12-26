package signalservice

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
)

// sendRetryReceipt sends a DecryptionErrorMessage back to a sender whose
// message we could not decrypt. The DEM is placed in Content.decryptionErrorMessage
// and sent as a regular encrypted message. This lets sendEncryptedMessage handle
// session establishment, device discovery, and registration IDs automatically.
func (snd *Sender) sendRetryReceipt(ctx context.Context,
	senderACI string, senderDevice uint32,
	originalContent []byte, originalType uint8, originalTimestamp uint64,
) error {
	dem, err := libsignal.NewDecryptionErrorMessage(originalContent, originalType, originalTimestamp, senderDevice)
	if err != nil {
		return fmt.Errorf("retry receipt: create DEM: %w", err)
	}
	defer dem.Destroy()

	demBytes, err := dem.Serialize()
	if err != nil {
		return fmt.Errorf("retry receipt: serialize DEM: %w", err)
	}

	content := &proto.Content{
		DecryptionErrorMessage: demBytes,
	}
	contentBytes, err := pb.Marshal(content)
	if err != nil {
		return fmt.Errorf("retry receipt: marshal content: %w", err)
	}

	return snd.sendEncryptedMessage(ctx, senderACI, contentBytes)
}

// handleRetryReceipt processes an incoming retry receipt (DecryptionErrorMessage)
// from a peer who couldn't decrypt our message. It archives the broken session
// and sends a null message to establish a fresh session.
func (snd *Sender) handleRetryReceipt(ctx context.Context,
	requesterACI string, requesterDevice uint32,
) error {
	// Archive the broken session.
	if err := snd.dataStore.ArchiveSession(requesterACI, requesterDevice); err != nil {
		return fmt.Errorf("handle retry: archive session: %w", err)
	}

	// Send a null message to establish a fresh session. Start with device 1 and
	// the requesting device to avoid an extra 409 round trip discovering it.
	initialDevices := []int{1}
	if requesterDevice != 1 {
		initialDevices = append(initialDevices, int(requesterDevice))
	}
	return snd.sendNullMessageWithDevices(ctx, requesterACI, initialDevices)
}

// sendNullMessageWithDevices sends a NullMessage starting with the given device list.
// Used for retry receipt handling where we know some devices upfront.
func (snd *Sender) sendNullMessageWithDevices(ctx context.Context, recipient string, initialDevices []int) error {
	contentBytes, err := makeNullMessageContent()
	if err != nil {
		return err
	}
	return snd.sendEncryptedMessageWithDevices(ctx, recipient, initialDevices, contentBytes)
}

// nullMessagePaddingSize matches Signal-Android's NullMessage padding length
// (PushServiceSocket.java / NullMessage).
const nullMessagePaddingSize = 140

// makeNullMessageContent creates a serialized NullMessage with random padding.
func makeNullMessageContent() ([]byte, error) {
	padding := make([]byte, nullMessagePaddingSize)
	if _, err := rand.Read(padding); err != nil {
		return nil, fmt.Errorf("null message: random padding: %w", err)
	}

	content := &proto.Content{
		NullMessage: &proto.NullMessage{
			Padding: padding,
		},
	}
	contentBytes, err := pb.Marshal(content)
	if err != nil {
		return nil, fmt.Errorf("null message: marshal: %w", err)
	}
	return contentBytes, nil
}

// prepareSendDevices resolves the device list for a recipient, filtering out
// the local device when sending to self. If providedDevices is non-nil, it
// uses that list (filtered); otherwise it loads from the store.
func (snd *Sender) prepareSendDevices(recipient string, providedDevices []int) (deviceIDs []int, skipDevice int, err error) {
	sendingToSelf := recipient == snd.localACI

	if providedDevices != nil {
		deviceIDs = make([]int, 0, len(providedDevices))
		for _, d := range providedDevices {
			if !sendingToSelf || d != snd.localDeviceID {
				deviceIDs = append(deviceIDs, d)
			}
		}
		if sendingToSelf {
			skipDevice = snd.localDeviceID
		}
	} else {
		deviceIDs, skipDevice = snd.initialDevices(recipient, sendingToSelf)
	}

	if len(deviceIDs) == 0 {
		if sendingToSelf {
			return nil, 0, fmt.Errorf("send: no other devices to send to (you only have device %d)", snd.localDeviceID)
		}
		deviceIDs = []int{1}
	}
	logf(snd.logger, "send: recipient=%s devices=%v sendingToSelf=%v", recipient, deviceIDs, sendingToSelf)
	return deviceIDs, skipDevice, nil
}

// sendEncryptedMessage encrypts and sends arbitrary Content bytes to a recipient.
// It handles session establishment (fetching pre-keys if needed) and retries on:
//   - 410 (stale devices): deletes stale sessions and retries
//   - 409 (mismatched devices): adds missing devices and retries
//
// The local device ID is excluded from the device list when sending to self (sync messages).
func (snd *Sender) sendEncryptedMessage(ctx context.Context, recipient string, contentBytes []byte) error {
	deviceIDs, skipDevice, err := snd.prepareSendDevices(recipient, nil)
	if err != nil {
		return err
	}
	return snd.withDeviceRetry(recipient, deviceIDs, skipDevice, func(devices []int) error {
		return snd.encryptAndSend(ctx, recipient, contentBytes, devices)
	})
}

// sendEncryptedMessageWithTimestamp is like sendEncryptedMessage but uses an explicit timestamp.
// This is needed for sync messages where the envelope timestamp must match the DataMessage timestamp.
func (snd *Sender) sendEncryptedMessageWithTimestamp(ctx context.Context, recipient string, contentBytes []byte, timestamp uint64) error {
	deviceIDs, skipDevice, err := snd.prepareSendDevices(recipient, nil)
	if err != nil {
		return err
	}
	return snd.withDeviceRetry(recipient, deviceIDs, skipDevice, func(devices []int) error {
		return snd.encryptAndSendWithTimestamp(ctx, recipient, contentBytes, devices, timestamp)
	})
}

// sendEncryptedMessageWithDevices encrypts and sends Content bytes starting with the
// given initial device list. Like sendEncryptedMessage, it handles the 409/410 retry
// loop, but starts with a known device list to reduce round trips.
func (snd *Sender) sendEncryptedMessageWithDevices(ctx context.Context, recipient string, initDevices []int, contentBytes []byte) error {
	deviceIDs, skipDevice, err := snd.prepareSendDevices(recipient, initDevices)
	if err != nil {
		return err
	}
	return snd.withDeviceRetry(recipient, deviceIDs, skipDevice, func(devices []int) error {
		return snd.encryptAndSend(ctx, recipient, contentBytes, devices)
	})
}

// encryptAndSend performs a single encrypt-and-send attempt for the given device IDs.
func (snd *Sender) encryptAndSend(ctx context.Context, recipient string, contentBytes []byte, deviceIDs []int) error {
	return snd.encryptAndSendWithIdentity(ctx, recipient, contentBytes, deviceIDs, uint64(time.Now().UnixMilli()), snd.cryptoStore)
}

// encryptAndSendWithTimestamp performs a single encrypt-and-send attempt with an explicit timestamp.
// This is used for sync messages where the envelope timestamp must match the DataMessage timestamp.
func (snd *Sender) encryptAndSendWithTimestamp(ctx context.Context, recipient string, contentBytes []byte, deviceIDs []int, timestamp uint64) error {
	return snd.encryptAndSendWithIdentity(ctx, recipient, contentBytes, deviceIDs, timestamp, snd.cryptoStore)
}

// encryptAndSendWithIdentity performs a single encrypt-and-send attempt using the given identity store.
func (snd *Sender) encryptAndSendWithIdentity(ctx context.Context, recipient string, contentBytes []byte, deviceIDs []int, timestamp uint64, identityStore libsignal.IdentityKeyStore) error {
	messages, err := snd.encryptForDevices(ctx, recipient, contentBytes, deviceIDs, identityStore)
	if err != nil {
		return err
	}
	msgList := &outgoingMessageList{
		needsSync:   snd.needsSync,
		Destination: recipient,
		Timestamp:   timestamp,
		Messages:    messages,
		Urgent:      !snd.nonUrgent,
		Online:      snd.online,
	}

	// Log outgoing message details for debugging.
	for _, m := range messages {
		logf(snd.logger, "outgoing: device=%d type=%v regID=%d contentLen=%d",
			m.DestinationDeviceID, m.Type, m.DestinationRegistrationID, len(contentBytes))
	}

	return snd.sendHTTPMessage(ctx, recipient, msgList)
}

// encryptForDevices also builds per-device sync messages embedded in a number change.
func (snd *Sender) encryptForDevices(ctx context.Context, recipient string, contentBytes []byte, deviceIDs []int, identityStore libsignal.IdentityKeyStore) ([]outgoingMessage, error) {
	local, err := libsignal.NewAddress(snd.localACI, uint32(snd.localDeviceID))
	if err != nil {
		return nil, fmt.Errorf("local address: %w", err)
	}
	defer local.Destroy()
	now := time.Now()

	// Add Signal transport padding before encryption.
	// Format: [content] [0x80] [0x00...] padded to 80-byte blocks.
	paddedContent := padMessage(contentBytes)

	var messages []outgoingMessage

	var skippedDevices []int

	for _, deviceID := range deviceIDs {
		addr, err := libsignal.NewAddress(recipient, uint32(deviceID))
		if err != nil {
			return nil, fmt.Errorf("send: create address for device %d: %w", deviceID, err)
		}

		session, err := snd.cryptoStore.LoadSession(addr)
		if err != nil {
			addr.Destroy()
			return nil, fmt.Errorf("send: load session for device %d: %w", deviceID, err)
		}

		var registrationID int

		if session == nil {
			// No session exists, fetch pre-keys and establish one.
			preKeyResp, err := snd.getPreKeys(ctx, recipient, deviceID)
			if err != nil {
				addr.Destroy()
				// 404 means the device no longer exists — skip it and clean up.
				if strings.Contains(err.Error(), "status 404") {
					logf(snd.logger, "send: device %d not found (404), removing", deviceID)
					_ = snd.dataStore.ArchiveSession(recipient, uint32(deviceID))
					skippedDevices = append(skippedDevices, deviceID)
					continue
				}
				return nil, fmt.Errorf("send: get pre-keys for device %d: %w", deviceID, err)
			}
			if len(preKeyResp.Devices) == 0 {
				addr.Destroy()
				return nil, fmt.Errorf("send: no devices in pre-key response for device %d", deviceID)
			}

			dev := preKeyResp.Devices[0]
			registrationID = dev.RegistrationID

			bundle, err := buildPreKeyBundle(preKeyResp.IdentityKey, dev)
			if err != nil {
				addr.Destroy()
				return nil, fmt.Errorf("send: build pre-key bundle for device %d: %w", deviceID, err)
			}

			if err := libsignal.ProcessPreKeyBundle(bundle, addr, local, snd.cryptoStore, identityStore, now); err != nil {
				bundle.Destroy()
				addr.Destroy()
				return nil, fmt.Errorf("send: process pre-key bundle for device %d: %w", deviceID, err)
			}
			bundle.Destroy()
		} else {
			// Session exists, get registration ID from the session record.
			regID, err := session.RemoteRegistrationID()
			session.Destroy()
			if err != nil {
				addr.Destroy()
				return nil, fmt.Errorf("send: get registration id for device %d: %w", deviceID, err)
			}
			registrationID = int(regID)
		}

		ciphertext, err := libsignal.Encrypt(paddedContent, addr, local, snd.cryptoStore, identityStore, now)
		addr.Destroy()
		if err != nil {
			return nil, fmt.Errorf("send: encrypt for device %d: %w", deviceID, err)
		}

		msgType, err := ciphertext.Type()
		if err != nil {
			ciphertext.Destroy()
			return nil, fmt.Errorf("send: ciphertext type for device %d: %w", deviceID, err)
		}

		ctBytes, err := ciphertext.Serialize()
		ciphertext.Destroy()
		if err != nil {
			return nil, fmt.Errorf("send: serialize ciphertext for device %d: %w", deviceID, err)
		}

		messages = append(messages, outgoingMessage{
			Type:                      envelopeTypeForCiphertext(msgType),
			DestinationDeviceID:       deviceID,
			DestinationRegistrationID: registrationID,
			Content:                   base64.StdEncoding.EncodeToString(ctBytes),
		})
	}

	// Remove any skipped (gone) devices from the stored device list.
	if len(skippedDevices) > 0 {
		remaining, _ := snd.dataStore.GetDevices(recipient)
		for _, skip := range skippedDevices {
			remaining = slices.DeleteFunc(remaining, func(id int) bool { return id == skip })
		}
		_ = snd.dataStore.SetDevices(recipient, remaining)
	}

	if len(messages) == 0 {
		return nil, fmt.Errorf("send: no reachable devices for %s", recipient)
	}

	return messages, nil
}
