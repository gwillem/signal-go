package libsignal

/*
#include "libsignal-ffi.h"
*/
import "C"

import "time"

// SessionRecord wraps a libsignal session record.
type SessionRecord struct {
	ptr *C.SignalSessionRecord
}

// DeserializeSessionRecord reconstructs a session record from serialized form.
func DeserializeSessionRecord(data []byte) (*SessionRecord, error) {
	var out C.SignalMutPointerSessionRecord
	if err := wrapError(C.signal_session_record_deserialize(&out, borrowedBuffer(data))); err != nil {
		return nil, err
	}
	return trackOwned(&SessionRecord{ptr: out.raw}), nil
}

// Serialize returns the serialized form of this session record.
func (r *SessionRecord) Serialize() ([]byte, error) {
	var buf C.SignalOwnedBuffer
	cPtr := C.SignalConstPointerSessionRecord{raw: r.ptr}
	if err := wrapError(C.signal_session_record_serialize(&buf, cPtr)); err != nil {
		return nil, err
	}
	return freeOwnedBuffer(buf), nil
}

// ArchiveCurrentState archives the current session state.
func (r *SessionRecord) ArchiveCurrentState() error {
	mPtr := C.SignalMutPointerSessionRecord{raw: r.ptr}
	return wrapError(C.signal_session_record_archive_current_state(mPtr))
}

// HasUsableSenderChain reports whether the record can encrypt. It cannot when
// it only has archived states, which are kept to decrypt late messages.
func (r *SessionRecord) HasUsableSenderChain(now time.Time) (bool, error) {
	var out C.bool
	err := wrapError(C.signal_session_record_has_usable_sender_chain(&out, C.SignalConstPointerSessionRecord{raw: r.ptr}, C.uint64_t(now.UnixMilli())))
	return bool(out), err
}

// RemoteRegistrationID returns the registration ID of the remote party.
// This is the ID that was provided during session establishment.
func (r *SessionRecord) RemoteRegistrationID() (uint32, error) {
	var out C.uint32_t
	cPtr := C.SignalConstPointerSessionRecord{raw: r.ptr}
	if err := wrapError(C.signal_session_record_get_remote_registration_id(&out, cPtr)); err != nil {
		return 0, err
	}
	return uint32(out), nil
}

// Destroy frees the underlying C resource.
func (r *SessionRecord) Destroy() {
	if r.ptr != nil {
		C.signal_session_record_destroy(C.SignalMutPointerSessionRecord{raw: r.ptr})
		releaseOwned(r)
		r.ptr = nil
	}
}

// CurrentRatchetKeyMatches delegates the retry-receipt comparison to libsignal.
func (r *SessionRecord) CurrentRatchetKeyMatches(key *PublicKey) (bool, error) {
	var matches C.bool
	err := wrapError(C.signal_session_record_current_ratchet_key_matches(&matches, C.SignalConstPointerSessionRecord{raw: r.ptr}, C.SignalConstPointerPublicKey{raw: key.ptr}))
	return bool(matches), err
}
