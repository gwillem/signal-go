package libsignal

/*
#include "libsignal-ffi.h"
*/
import "C"

// CiphertextMessage type constants.
const (
	CiphertextMessageTypeWhisper   = 2
	CiphertextMessageTypePreKey    = 3
	CiphertextMessageTypeSenderKey = 7
	CiphertextMessageTypePlaintext = 8
)

// CiphertextMessage wraps a libsignal ciphertext message.
type CiphertextMessage struct {
	ptr *C.SignalCiphertextMessage
}

// Type returns the message type (PreKey, Whisper, etc).
func (m *CiphertextMessage) Type() (uint8, error) {
	var out C.uint8_t
	cPtr := C.SignalConstPointerCiphertextMessage{raw: m.ptr}
	if err := wrapError(C.signal_ciphertext_message_type(&out, cPtr)); err != nil {
		return 0, err
	}
	return uint8(out), nil
}

// Serialize returns the serialized form of the ciphertext message.
func (m *CiphertextMessage) Serialize() ([]byte, error) {
	var buf C.SignalOwnedBuffer
	cPtr := C.SignalConstPointerCiphertextMessage{raw: m.ptr}
	if err := wrapError(C.signal_ciphertext_message_serialize(&buf, cPtr)); err != nil {
		return nil, err
	}
	return freeOwnedBuffer(buf), nil
}

// Destroy frees the underlying C resource.
func (m *CiphertextMessage) Destroy() {
	if m.ptr != nil {
		C.signal_ciphertext_message_destroy(C.SignalMutPointerCiphertextMessage{raw: m.ptr})
		releaseOwned(m)
		m.ptr = nil
	}
}

// PreKeySignalMessage wraps a pre-key signal message (first message in a session).
type PreKeySignalMessage struct {
	ptr *C.SignalPreKeySignalMessage
}

// DeserializePreKeySignalMessage reconstructs from serialized form.
func DeserializePreKeySignalMessage(data []byte) (*PreKeySignalMessage, error) {
	var out C.SignalMutPointerPreKeySignalMessage
	if err := wrapError(C.signal_pre_key_signal_message_deserialize(&out, borrowedBuffer(data))); err != nil {
		return nil, err
	}
	return trackOwned(&PreKeySignalMessage{ptr: out.raw}), nil
}

// Serialize returns the serialized form.
func (m *PreKeySignalMessage) Serialize() ([]byte, error) {
	var buf C.SignalOwnedBuffer
	cPtr := C.SignalConstPointerPreKeySignalMessage{raw: m.ptr}
	if err := wrapError(C.signal_pre_key_signal_message_serialize(&buf, cPtr)); err != nil {
		return nil, err
	}
	return freeOwnedBuffer(buf), nil
}

// Destroy frees the underlying C resource.
func (m *PreKeySignalMessage) Destroy() {
	if m.ptr != nil {
		C.signal_pre_key_signal_message_destroy(C.SignalMutPointerPreKeySignalMessage{raw: m.ptr})
		releaseOwned(m)
		m.ptr = nil
	}
}

// PreKeyID returns the one-time pre-key ID, or 0 if none.
func (m *PreKeySignalMessage) PreKeyID() (uint32, error) {
	var out C.uint32_t
	cPtr := C.SignalConstPointerPreKeySignalMessage{raw: m.ptr}
	if err := wrapError(C.signal_pre_key_signal_message_get_pre_key_id(&out, cPtr)); err != nil {
		return 0, err
	}
	return uint32(out), nil
}

// SignedPreKeyID returns the signed pre-key ID.
func (m *PreKeySignalMessage) SignedPreKeyID() (uint32, error) {
	var out C.uint32_t
	cPtr := C.SignalConstPointerPreKeySignalMessage{raw: m.ptr}
	if err := wrapError(C.signal_pre_key_signal_message_get_signed_pre_key_id(&out, cPtr)); err != nil {
		return 0, err
	}
	return uint32(out), nil
}

// RegistrationID returns the sender's registration ID.
func (m *PreKeySignalMessage) RegistrationID() (uint32, error) {
	var out C.uint32_t
	cPtr := C.SignalConstPointerPreKeySignalMessage{raw: m.ptr}
	if err := wrapError(C.signal_pre_key_signal_message_get_registration_id(&out, cPtr)); err != nil {
		return 0, err
	}
	return uint32(out), nil
}

// Version returns the protocol version.
func (m *PreKeySignalMessage) Version() (uint32, error) {
	var out C.uint32_t
	cPtr := C.SignalConstPointerPreKeySignalMessage{raw: m.ptr}
	if err := wrapError(C.signal_pre_key_signal_message_get_version(&out, cPtr)); err != nil {
		return 0, err
	}
	return uint32(out), nil
}

// IdentityKey returns the sender's identity public key from the message.
func (m *PreKeySignalMessage) IdentityKey() (*PublicKey, error) {
	var out C.SignalMutPointerPublicKey
	cPtr := C.SignalConstPointerPreKeySignalMessage{raw: m.ptr}
	if err := wrapError(C.signal_pre_key_signal_message_get_identity_key(&out, cPtr)); err != nil {
		return nil, err
	}
	return trackOwned(&PublicKey{ptr: out.raw}), nil
}

// SignalMessage wraps a regular signal message (after session is established).
type SignalMessage struct {
	ptr *C.SignalSignalMessage
}

// DeserializeSignalMessage reconstructs from serialized form.
func DeserializeSignalMessage(data []byte) (*SignalMessage, error) {
	var out C.SignalMutPointerSignalMessage
	if err := wrapError(C.signal_message_deserialize(&out, borrowedBuffer(data))); err != nil {
		return nil, err
	}
	return trackOwned(&SignalMessage{ptr: out.raw}), nil
}

// Destroy frees the underlying C resource.
func (m *SignalMessage) Destroy() {
	if m.ptr != nil {
		C.signal_message_destroy(C.SignalMutPointerSignalMessage{raw: m.ptr})
		releaseOwned(m)
		m.ptr = nil
	}
}
