package libsignal

/*
#include "libsignal-ffi.h"
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"errors"
	"strings"
	"time"
	"unsafe"
)

// SVR2Request validates the enclave attestation and performs one exchange.
// The caller supplies only the binary websocket transport.
func SVR2Request(enclave, attestation, plain []byte, exchange func([]byte) ([]byte, error)) ([]byte, error) {
	if len(enclave) != 32 || len(attestation) == 0 || len(plain) == 0 {
		return nil, errors.New("invalid SVR2 input")
	}
	var state C.SignalMutPointerSgxClientState
	if err := wrapError(C.signal_svr2_client_new(&state, borrowedBuffer(enclave), borrowedBuffer(attestation), C.uint64_t(time.Now().UnixMilli()))); err != nil {
		return nil, err
	}
	defer func() { _ = wrapError(C.signal_sgx_client_state_destroy(state)) }()
	var out C.SignalOwnedBuffer
	if err := wrapError(C.signal_sgx_client_state_initial_request(&out, C.SignalConstPointerSgxClientState(state))); err != nil {
		return nil, err
	}
	handshake, err := exchange(freeOwnedBuffer(out))
	if err != nil {
		return nil, err
	}
	if err = wrapError(C.signal_sgx_client_state_complete_handshake(state, borrowedBuffer(handshake))); err != nil {
		return nil, err
	}
	if err = wrapError(C.signal_sgx_client_state_established_send(&out, state, borrowedBuffer(plain))); err != nil {
		return nil, err
	}
	response, err := exchange(freeOwnedBuffer(out))
	if err != nil {
		return nil, err
	}
	if err = wrapError(C.signal_sgx_client_state_established_recv(&out, state, borrowedBuffer(response))); err != nil {
		return nil, err
	}
	return freeOwnedBuffer(out), nil
}

func SVR2PINKeys(normalized []byte, user string, enclave []byte) (access, encryption [32]byte, err error) {
	if len(normalized) == 0 || len(enclave) != 32 || user == "" || strings.IndexByte(user, 0) >= 0 {
		return access, encryption, errors.New("invalid SVR2 PIN inputs")
	}
	username := C.CString(user)
	defer C.free(unsafe.Pointer(username))
	var hash C.SignalMutPointerPinHash
	if err = wrapError(C.signal_pin_hash_from_username_mrenclave(&hash, borrowedBuffer(normalized), (*C.int8_t)(unsafe.Pointer(username)), borrowedBuffer(enclave))); err != nil {
		return
	}
	defer func() { _ = wrapError(C.signal_pin_hash_destroy(hash)) }()
	ptr := C.SignalConstPointerPinHash(hash)
	if err = wrapError(C.signal_pin_hash_access_key((*C.SignalType_FixedArray32_uint8_t)(unsafe.Pointer(&access)), ptr)); err != nil {
		return
	}
	err = wrapError(C.signal_pin_hash_encryption_key((*C.SignalType_FixedArray32_uint8_t)(unsafe.Pointer(&encryption)), ptr))
	return
}

// RegistrationLock enables the account lock with the master key, or clears
// it when the caller has explicitly requested removal.
func RegistrationLock(ctx context.Context, rt *TokioAsyncContext, manager *ConnectionManager, aci string, password string, key []byte, remove bool) error {
	if !remove && len(key) != 32 {
		return errors.New("invalid registration lock key")
	}
	return withAuthenticatedChat(ctx, rt, manager, aci, 1, password, func(ctx context.Context, runtime chatRuntime, chat chatConnection) error {
		return chatCall(ctx, runtime, func(p *C.SignalCPromisebool) *C.SignalFfiError {
			if remove {
				return C.signal_authenticated_chat_connection_clear_registration_lock(p, runtime, chat)
			}
			return C.signal_authenticated_chat_connection_set_registration_lock(p, runtime, chat, C.SignalType_ConstPointer_FixedArray32_uint8_t(unsafe.Pointer(&key[0])))
		})
	})
}

// RegistrationLockToken derives the token used by registration and number changes.
func RegistrationLockToken(master [32]byte) ([32]byte, error) {
	var out [32]byte
	err := wrapError(C.signal_svr_key_derive_registration_lock((*C.SignalType_FixedArray32_uint8_t)(unsafe.Pointer(&out)), C.SignalType_ConstPointer_FixedArray32_uint8_t(unsafe.Pointer(&master))))
	return out, err
}

// RegistrationRecoveryPassword uses the account's existing SVR master key.
func RegistrationRecoveryPassword(master [32]byte) ([32]byte, error) {
	var out [32]byte
	err := wrapError(C.signal_svr_key_derive_registration_recovery_password((*C.SignalType_FixedArray32_uint8_t)(unsafe.Pointer(&out)), C.SignalType_ConstPointer_FixedArray32_uint8_t(unsafe.Pointer(&master))))
	return out, err
}
