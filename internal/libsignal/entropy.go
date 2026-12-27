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

// StorageMasterKey obtains the SVR master key from a provisioning or sync
// message. Validate the pool before deriving and keep it out of error text.
func StorageMasterKey(pool string) ([]byte, error) {
	invalid := errors.New("invalid account entropy pool")
	if len(pool) != 64 || strings.IndexByte(pool, 0) >= 0 {
		return nil, invalid
	}
	p := C.CString(pool)
	defer C.free(unsafe.Pointer(p))
	entropy := (*C.int8_t)(unsafe.Pointer(p))
	var valid C.bool
	if err := wrapError(C.signal_account_entropy_pool_is_valid(&valid, entropy)); err != nil || !bool(valid) {
		return nil, invalid
	}
	var out C.SignalType_FixedArray32_uint8_t
	if err := wrapError(C.signal_account_entropy_pool_derive_svr_key(&out, entropy)); err != nil {
		return nil, invalid
	}
	return C.GoBytes(unsafe.Pointer(&out), 32), nil
}

// GenerateAccountEntropyPool generates the primary account secret from which
// libsignal derives the master key shared with linked devices.
func GenerateAccountEntropyPool() (string, error) {
	var out C.SignalCStringPtr
	if err := wrapError(C.signal_account_entropy_pool_generate(&out)); err != nil {
		return "", err
	}
	defer C.signal_free_string(out)
	return C.GoString((*C.char)(unsafe.Pointer(out))), nil
}
