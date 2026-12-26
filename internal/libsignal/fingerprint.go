package libsignal

/*
#include "libsignal-ffi.h"
*/
import "C"

import (
	"unsafe"

	"github.com/google/uuid"
)

// Fingerprint returns the version 2 numeric safety number and the local QR payload.
func Fingerprint(localID, remoteID uuid.UUID, localKey, remoteKey []byte) (string, []byte, error) {
	local, err := DeserializePublicKey(localKey)
	if err != nil {
		return "", nil, err
	}
	defer local.Destroy()
	remote, err := DeserializePublicKey(remoteKey)
	if err != nil {
		return "", nil, err
	}
	defer remote.Destroy()
	var out C.SignalMutPointerFingerprint
	if err = wrapError(C.signal_fingerprint_new(&out, 5200, 2, borrowedBuffer(localID[:]), C.SignalConstPointerPublicKey{raw: local.ptr}, borrowedBuffer(remoteID[:]), C.SignalConstPointerPublicKey{raw: remote.ptr})); err != nil {
		return "", nil, err
	}
	defer C.signal_fingerprint_destroy(out)
	ptr := C.SignalConstPointerFingerprint{raw: out.raw}
	var display C.SignalCStringPtr
	if err = wrapError(C.signal_fingerprint_display_string(&display, ptr)); err != nil {
		return "", nil, err
	}
	defer C.signal_free_string(display)
	var scan C.SignalOwnedBuffer
	if err = wrapError(C.signal_fingerprint_scannable_encoding(&scan, ptr)); err != nil {
		return "", nil, err
	}
	return C.GoString((*C.char)(unsafe.Pointer(display))), freeOwnedBuffer(scan), nil
}

// CompareFingerprints compares opposite parties' QR payloads.
func CompareFingerprints(ours, theirs []byte) (bool, error) {
	var same C.bool
	err := wrapError(C.signal_fingerprint_compare(&same, borrowedBuffer(ours), borrowedBuffer(theirs)))
	return bool(same), err
}
