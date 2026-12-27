package libsignal

/*
#include "libsignal-ffi.h"
*/
import "C"

import (
	"crypto/rand"
	"fmt"
	"time"
	"unsafe"
)

func randomGroupSeed() (seed C.SignalType_FixedArray32_uint8_t) {
	rand.Read(unsafe.Slice((*byte)(unsafe.Pointer(&seed)), len(seed)))
	return
}

func (p GroupSecretParams) EncryptBlob(plain []byte) ([]byte, error) {
	var out C.SignalOwnedBuffer
	seed := randomGroupSeed()
	if err := wrapError(C.signal_group_secret_params_encrypt_blob_with_padding_deterministic(&out, (*C.SignalType_FixedArray289_uint8_t)(unsafe.Pointer(&p)), &seed, borrowedBuffer(plain), 0)); err != nil {
		return nil, err
	}
	return freeOwnedBuffer(out), nil
}

func (p GroupSecretParams) EncryptServiceID(id [17]byte) ([]byte, error) {
	var out [65]byte
	if err := wrapError(C.signal_group_secret_params_encrypt_service_id((*C.SignalType_FixedArray65_uint8_t)(unsafe.Pointer(&out)), (*C.SignalType_FixedArray289_uint8_t)(unsafe.Pointer(&p)), (*C.SignalType_FixedArray17_uint8_t)(unsafe.Pointer(&id)))); err != nil {
		return nil, err
	}
	return out[:], nil
}

// GroupPresentation keeps the credential context private while the caller
// exchanges the serialized request for the service's expiring credential.
func (p GroupSecretParams) GroupPresentation(params string, aci [16]byte, key []byte, exchange func([]byte) ([]byte, error)) ([]byte, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("expected 32-byte profile key")
	}
	server, err := NewServerPublicParamsFromBase64(params)
	if err != nil {
		return nil, err
	}
	defer server.Close()
	sp := C.SignalConstPointerServerPublicParams(server.ptr)
	var id C.SignalType_FixedArray17_uint8_t
	for i, v := range aci {
		id[i+1] = C.uchar(v)
	}
	seed := randomGroupSeed()
	var ctx C.SignalType_FixedArray473_uint8_t
	if err = wrapError(C.signal_server_public_params_create_profile_key_credential_request_context_deterministic(&ctx, sp, &seed, &id, (*C.SignalType_FixedArray32_uint8_t)(unsafe.Pointer(&key[0])))); err != nil {
		return nil, err
	}
	var req C.SignalType_FixedArray329_uint8_t
	if err = wrapError(C.signal_profile_key_credential_request_context_get_request(&req, &ctx)); err != nil {
		return nil, err
	}
	response, err := exchange(C.GoBytes(unsafe.Pointer(&req), C.int(len(req))))
	if err != nil {
		return nil, err
	}
	if len(response) != 497 {
		return nil, fmt.Errorf("unexpected profile credential response size %d", len(response))
	}
	var cred C.SignalType_FixedArray153_uint8_t
	if err = wrapError(C.signal_server_public_params_receive_expiring_profile_key_credential(&cred, sp, &ctx, (*C.SignalType_FixedArray497_uint8_t)(unsafe.Pointer(&response[0])), C.uint64_t(time.Now().Unix()))); err != nil {
		return nil, err
	}
	var out C.SignalOwnedBuffer
	seed = randomGroupSeed()
	if err = wrapError(C.signal_server_public_params_create_expiring_profile_key_credential_presentation_deterministic(&out, sp, &seed, (*C.SignalType_FixedArray289_uint8_t)(unsafe.Pointer(&p)), &cred)); err != nil {
		return nil, err
	}
	return freeOwnedBuffer(out), nil
}
