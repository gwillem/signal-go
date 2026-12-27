package libsignal

/*
#include "libsignal-ffi.h"
*/
import "C"
import "errors"

// EncryptProvisionMessage returns the serialized ProvisionEnvelope for a
// secondary device's public key, as supplied in its device link URI.
func EncryptProvisionMessage(key, plain []byte) ([]byte, error) {
	if len(key) != 33 || key[0] != 5 || len(plain) == 0 {
		return nil, errors.New("invalid provisioning input")
	}
	var pub C.SignalMutPointerProvisioningPublicKey
	if err := wrapError(C.signal_provisioning_public_key_deserialize(&pub, borrowedBuffer(key))); err != nil {
		return nil, err
	}
	defer func() { _ = wrapError(C.signal_provisioning_public_key_destroy(pub)) }()
	var out C.SignalOwnedBuffer
	if err := wrapError(C.signal_provisioning_encrypt_provision_message(&out, C.SignalConstPointerProvisioningPublicKey(pub), borrowedBuffer(plain))); err != nil {
		return nil, err
	}
	return freeOwnedBuffer(out), nil
}
