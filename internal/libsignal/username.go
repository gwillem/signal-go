package libsignal

/*
#include "libsignal-ffi.h"
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"strings"
	"unsafe"
)

// UsernameHash validates a complete username and hashes it using libsignal.
func UsernameHash(username string) ([]byte, error) {
	if strings.IndexByte(username, 0) >= 0 {
		return nil, errors.New("invalid username")
	}
	var hash C.SignalType_FixedArray32_uint8_t
	name := C.CString(username)
	defer C.free(unsafe.Pointer(name))
	if err := wrapError(C.signal_username_hash(&hash, (*C.int8_t)(unsafe.Pointer(name)))); err != nil {
		return nil, err
	}
	return C.GoBytes(unsafe.Pointer(&hash), 32), nil
}

func DecryptUsernameLink(entropy, encrypted []byte) (string, error) {
	var out C.SignalCStringPtr
	if err := wrapError(C.signal_username_link_decrypt_username(&out, borrowedBuffer(entropy), borrowedBuffer(encrypted))); err != nil {
		return "", err
	}
	defer C.signal_free_string(out)
	return C.GoString((*C.char)(unsafe.Pointer(out))), nil
}
