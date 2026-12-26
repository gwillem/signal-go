package libsignal

/*
#include "libsignal-ffi.h"

// Bridge functions defined in bridge.c — each wraps a Go //export function,
// converting by-value wrapper structs to raw pointers.
extern int bridge_load_session(void *ctx, SignalMutPointerSessionRecord *recordp, SignalMutPointerProtocolAddress address);
extern int bridge_store_session(void *ctx, SignalMutPointerProtocolAddress address, SignalMutPointerSessionRecord record);
extern int bridge_get_identity_key_pair(void *ctx, SignalPairOfMutPointerPrivateKeyMutPointerPublicKey *keyp);
extern int bridge_get_local_registration_id(void *ctx, uint32_t *idp);
extern int bridge_save_identity_key(void *ctx, uint8_t *out, SignalMutPointerProtocolAddress address, SignalMutPointerPublicKey key);
extern int bridge_get_identity_key(void *ctx, SignalMutPointerPublicKey *keyp, SignalMutPointerProtocolAddress address);
extern int bridge_is_trusted_identity(void *ctx, bool *out, SignalMutPointerProtocolAddress address, SignalMutPointerPublicKey key, uint32_t direction);
extern int bridge_load_pre_key(void *ctx, SignalMutPointerPreKeyRecord *recordp, uint32_t id);
extern int bridge_store_pre_key(void *ctx, uint32_t id, SignalMutPointerPreKeyRecord record);
extern int bridge_remove_pre_key(void *ctx, uint32_t id);
extern int bridge_load_signed_pre_key(void *ctx, SignalMutPointerSignedPreKeyRecord *recordp, uint32_t id);
extern int bridge_store_signed_pre_key(void *ctx, uint32_t id, SignalMutPointerSignedPreKeyRecord record);
extern int bridge_load_kyber_pre_key(void *ctx, SignalMutPointerKyberPreKeyRecord *recordp, uint32_t id);
extern int bridge_store_kyber_pre_key(void *ctx, uint32_t id, SignalMutPointerKyberPreKeyRecord record);
extern int bridge_mark_kyber_pre_key_used(void *ctx, uint32_t id, uint32_t ec_prekey_id, SignalMutPointerPublicKey base_key);
extern int bridge_load_sender_key(void *ctx, SignalMutPointerSenderKeyRecord *recordp, SignalMutPointerProtocolAddress sender, SignalUuid distribution_id);
extern int bridge_store_sender_key(void *ctx, SignalMutPointerProtocolAddress sender, SignalUuid distribution_id, SignalMutPointerSenderKeyRecord record);
// No-op destroy function - Go handles actual cleanup via deferred cleanup functions.
extern void bridge_noop_destroy(void *ctx);

static inline SignalSessionStore makeSessionStore(void *ctx) {
    return (SignalSessionStore){
        .ctx = ctx,
        .load_session = bridge_load_session,
        .store_session = bridge_store_session,
        .destroy = bridge_noop_destroy,
    };
}
// Match libsignal's default for archived sessions. Never replace the active identity.
static inline int bridge_record_received(void *ctx, SignalMutPointerProtocolAddress addr, SignalMutPointerPublicKey key) {
    return 0;
}

static inline SignalIdentityKeyStore makeIdentityKeyStore(void *ctx) {
    return (SignalIdentityKeyStore){
        .ctx = ctx,
        .get_local_identity_key_pair = bridge_get_identity_key_pair,
        .get_local_registration_id = bridge_get_local_registration_id,
        .get_identity_key = bridge_get_identity_key,
        .save_identity_key = bridge_save_identity_key,
        .record_received_identity_key = bridge_record_received,
        .is_trusted_identity = bridge_is_trusted_identity,
        .destroy = bridge_noop_destroy,
    };
}
static inline SignalPreKeyStore makePreKeyStore(void *ctx) {
    return (SignalPreKeyStore){
        .ctx = ctx,
        .load_pre_key = bridge_load_pre_key,
        .store_pre_key = bridge_store_pre_key,
        .remove_pre_key = bridge_remove_pre_key,
        .destroy = bridge_noop_destroy,
    };
}
static inline SignalSignedPreKeyStore makeSignedPreKeyStore(void *ctx) {
    return (SignalSignedPreKeyStore){
        .ctx = ctx,
        .load_signed_pre_key = bridge_load_signed_pre_key,
        .store_signed_pre_key = bridge_store_signed_pre_key,
        .destroy = bridge_noop_destroy,
    };
}
static inline SignalKyberPreKeyStore makeKyberPreKeyStore(void *ctx) {
    return (SignalKyberPreKeyStore){
        .ctx = ctx,
        .load_kyber_pre_key = bridge_load_kyber_pre_key,
        .store_kyber_pre_key = bridge_store_kyber_pre_key,
        .mark_kyber_pre_key_used = bridge_mark_kyber_pre_key_used,
        .destroy = bridge_noop_destroy,
    };
}
static inline SignalSenderKeyStore makeSenderKeyStore(void *ctx) {
    return (SignalSenderKeyStore){
        .ctx = ctx,
        .load_sender_key = bridge_load_sender_key,
        .store_sender_key = bridge_store_sender_key,
        .destroy = bridge_noop_destroy,
    };
}
*/
import "C"
import (
	"log"
	"runtime"
	"unsafe"
)

// Keep callback diagnostics scoped to the account that owns the store.
func callbackErrf(store any, format string, args ...any) {
	if source, ok := store.(interface{ CallbackLogger() *log.Logger }); ok {
		if logger := source.CallbackLogger(); logger != nil {
			logger.Printf(format, args...)
		}
	}
}

// --- Session Store callbacks ---

//export goLoadSession
func goLoadSession(ctx unsafe.Pointer, recordp *C.SignalMutPointerSessionRecord, address *C.SignalProtocolAddress) C.int {
	store := restorePointer(ctx).(SessionStore)
	addr := &Address{ptr: address}
	rec, err := store.LoadSession(addr)
	addr.ptr = nil // prevent Destroy of borrowed pointer
	if err != nil {
		callbackErrf(store, "load_session: %v", err)
		return -1
	}
	if rec != nil {
		recordp.raw = rec.ptr
		releaseOwned(rec)
	}
	return 0
}

//export goStoreSession
func goStoreSession(ctx unsafe.Pointer, address *C.SignalProtocolAddress, record *C.SignalSessionRecord) C.int {
	store := restorePointer(ctx).(SessionStore)
	addr := &Address{ptr: address}

	// Serialize the borrowed C pointer to bytes — pass directly to store
	var buf C.SignalOwnedBuffer
	if err := wrapError(C.signal_session_record_serialize(&buf, C.SignalConstPointerSessionRecord{raw: record})); err != nil {
		callbackErrf(store, "store_session: serialize: %v", err)
		return -1
	}
	data := freeOwnedBuffer(buf)

	err := store.StoreSession(addr, data)
	addr.ptr = nil
	if err != nil {
		callbackErrf(store, "store_session: store: %v", err)
		return -1
	}
	return 0
}

// --- Identity Key Store callbacks ---

//export goGetIdentityKeyPair
func goGetIdentityKeyPair(ctx unsafe.Pointer, keyp *C.SignalPairOfMutPointerPrivateKeyMutPointerPublicKey) C.int {
	store := restorePointer(ctx).(IdentityKeyStore)
	key, err := store.GetIdentityKeyPair()
	if err != nil {
		callbackErrf(store, "get_identity_key_pair: %v", err)
		return -1
	}
	if key == nil {
		return -1
	}
	pub, err := key.PublicKey()
	if err != nil {
		key.Destroy()
		callbackErrf(store, "get_identity_key_pair: %v", err)
		return -1
	}
	// Both allocations transfer to Rust.
	keyp.first.raw = key.ptr
	releaseOwned(key)
	keyp.second.raw = pub.ptr
	releaseOwned(pub)
	return 0
}

//export goGetLocalRegistrationId
func goGetLocalRegistrationId(ctx unsafe.Pointer, idp *C.uint32_t) C.int {
	store := restorePointer(ctx).(IdentityKeyStore)
	id, err := store.GetLocalRegistrationID()
	if err != nil {
		callbackErrf(store, "get_local_registration_id: %v", err)
		return -1
	}
	*idp = C.uint32_t(id)
	return 0
}

//export goSaveIdentityKey
func goSaveIdentityKey(ctx unsafe.Pointer, out *C.uint8_t, address *C.SignalProtocolAddress, key *C.SignalPublicKey) C.int {
	store := restorePointer(ctx).(IdentityKeyStore)
	addr := &Address{ptr: address}

	// Serialize the borrowed C pointer to bytes — pass directly to store
	var buf C.SignalOwnedBuffer
	if err := wrapError(C.signal_publickey_serialize(&buf, C.SignalConstPointerPublicKey{raw: key})); err != nil {
		callbackErrf(store, "save_identity_key: serialize public key: %v", err)
		return -1
	}
	data := freeOwnedBuffer(buf)

	replaced, err := store.SaveIdentityKey(addr, data)
	addr.ptr = nil
	if err != nil {
		callbackErrf(store, "save_identity_key: store: %v", err)
		return -1
	}

	// Return IdentityChange enum: 0 = NewOrUnchanged, 1 = ReplacedExisting
	if replaced {
		*out = 1
	} else {
		*out = 0
	}
	return 0
}

//export goGetIdentityKey
func goGetIdentityKey(ctx unsafe.Pointer, keyp *C.SignalMutPointerPublicKey, address *C.SignalProtocolAddress) C.int {
	store := restorePointer(ctx).(IdentityKeyStore)
	addr := &Address{ptr: address}
	key, err := store.GetIdentityKey(addr)
	addr.ptr = nil
	if err != nil {
		callbackErrf(store, "get_identity_key: %v", err)
		return -1
	}
	if key != nil {
		keyp.raw = key.ptr
		releaseOwned(key)
	}
	return 0
}

//export goIsTrustedIdentity
func goIsTrustedIdentity(ctx unsafe.Pointer, out *C.bool, address *C.SignalProtocolAddress, key *C.SignalPublicKey, direction C.uint32_t) C.int {
	store := restorePointer(ctx).(IdentityKeyStore)
	addr := &Address{ptr: address}
	pub := &PublicKey{ptr: key}
	trusted, err := store.IsTrustedIdentity(addr, pub, uint(direction))
	addr.ptr = nil
	pub.ptr = nil // prevent Destroy of borrowed pointer
	if err != nil {
		callbackErrf(store, "is_trusted_identity: %v", err)
		return -1
	}
	*out = C.bool(trusted)
	return 0
}

// --- PreKey Store callbacks ---

//export goLoadPreKey
func goLoadPreKey(ctx unsafe.Pointer, recordp *C.SignalMutPointerPreKeyRecord, id C.uint32_t) C.int {
	store := restorePointer(ctx).(PreKeyStore)
	rec, err := store.LoadPreKey(uint32(id))
	if err != nil {
		callbackErrf(store, "load_pre_key(%d): %v", id, err)
		return -1
	}
	if rec != nil {
		recordp.raw = rec.ptr
		releaseOwned(rec)
	}
	return 0
}

//export goStorePreKey
func goStorePreKey(ctx unsafe.Pointer, id C.uint32_t, record *C.SignalPreKeyRecord) C.int {
	store := restorePointer(ctx).(PreKeyStore)

	// Serialize the borrowed C pointer to bytes — pass directly to store
	var buf C.SignalOwnedBuffer
	if err := wrapError(C.signal_pre_key_record_serialize(&buf, C.SignalConstPointerPreKeyRecord{raw: record})); err != nil {
		return -1
	}
	data := freeOwnedBuffer(buf)

	if err := store.StorePreKey(uint32(id), data); err != nil {
		return -1
	}
	return 0
}

//export goRemovePreKey
func goRemovePreKey(ctx unsafe.Pointer, id C.uint32_t) C.int {
	store := restorePointer(ctx).(PreKeyStore)
	if err := store.RemovePreKey(uint32(id)); err != nil {
		return -1
	}
	return 0
}

// --- Signed PreKey Store callbacks ---

//export goLoadSignedPreKey
func goLoadSignedPreKey(ctx unsafe.Pointer, recordp *C.SignalMutPointerSignedPreKeyRecord, id C.uint32_t) C.int {
	store := restorePointer(ctx).(SignedPreKeyStore)
	rec, err := store.LoadSignedPreKey(uint32(id))
	if err != nil {
		return -1
	}
	if rec != nil {
		recordp.raw = rec.ptr
		releaseOwned(rec)
	}
	return 0
}

//export goStoreSignedPreKey
func goStoreSignedPreKey(ctx unsafe.Pointer, id C.uint32_t, record *C.SignalSignedPreKeyRecord) C.int {
	store := restorePointer(ctx).(SignedPreKeyStore)

	// Serialize the borrowed C pointer to bytes — pass directly to store
	var buf C.SignalOwnedBuffer
	if err := wrapError(C.signal_signed_pre_key_record_serialize(&buf, C.SignalConstPointerSignedPreKeyRecord{raw: record})); err != nil {
		return -1
	}
	data := freeOwnedBuffer(buf)

	if err := store.StoreSignedPreKey(uint32(id), data); err != nil {
		return -1
	}
	return 0
}

// --- Kyber PreKey Store callbacks ---

//export goLoadKyberPreKey
func goLoadKyberPreKey(ctx unsafe.Pointer, recordp *C.SignalMutPointerKyberPreKeyRecord, id C.uint32_t) C.int {
	store := restorePointer(ctx).(KyberPreKeyStore)
	rec, err := store.LoadKyberPreKey(uint32(id))
	if err != nil {
		return -1
	}
	if rec != nil {
		recordp.raw = rec.ptr
		releaseOwned(rec)
	}
	return 0
}

//export goStoreKyberPreKey
func goStoreKyberPreKey(ctx unsafe.Pointer, id C.uint32_t, record *C.SignalKyberPreKeyRecord) C.int {
	store := restorePointer(ctx).(KyberPreKeyStore)

	// Serialize the borrowed C pointer to bytes — pass directly to store
	var buf C.SignalOwnedBuffer
	if err := wrapError(C.signal_kyber_pre_key_record_serialize(&buf, C.SignalConstPointerKyberPreKeyRecord{raw: record})); err != nil {
		return -1
	}
	data := freeOwnedBuffer(buf)

	if err := store.StoreKyberPreKey(uint32(id), data); err != nil {
		return -1
	}
	return 0
}

//export goMarkKyberPreKeyUsed
func goMarkKyberPreKeyUsed(ctx unsafe.Pointer, id C.uint32_t, ecPreKeyID C.uint32_t, baseKey *C.SignalPublicKey) C.int {
	store := restorePointer(ctx).(KyberPreKeyStore)

	// Serialize the base key if provided (may be NULL)
	var keyData []byte
	if baseKey != nil {
		var buf C.SignalOwnedBuffer
		if err := wrapError(C.signal_publickey_serialize(&buf, C.SignalConstPointerPublicKey{raw: baseKey})); err != nil {
			return -1
		}
		keyData = freeOwnedBuffer(buf)
	}

	if err := store.MarkKyberPreKeyUsed(uint32(id), uint32(ecPreKeyID), keyData); err != nil {
		return -1
	}
	return 0
}

// --- Sender Key Store callbacks ---

//export goLoadSenderKey
func goLoadSenderKey(ctx unsafe.Pointer, recordp *C.SignalMutPointerSenderKeyRecord, sender *C.SignalProtocolAddress, distributionID C.SignalUuid) C.int {
	store := restorePointer(ctx).(SenderKeyStore)
	addr := &Address{ptr: sender}

	// Convert SignalUuid to [16]byte
	var distID [16]byte
	for i := range 16 {
		distID[i] = byte(distributionID.bytes[i])
	}

	rec, err := store.LoadSenderKey(addr, distID)
	addr.ptr = nil // prevent Destroy of borrowed pointer
	if err != nil {
		callbackErrf(store, "load_sender_key: %v", err)
		return -1
	}
	if rec != nil {
		recordp.raw = rec.ptr
		releaseOwned(rec)
	}
	return 0
}

//export goStoreSenderKey
func goStoreSenderKey(ctx unsafe.Pointer, sender *C.SignalProtocolAddress, distributionID C.SignalUuid, record *C.SignalSenderKeyRecord) C.int {
	store := restorePointer(ctx).(SenderKeyStore)
	addr := &Address{ptr: sender}

	// Convert SignalUuid to [16]byte
	var distID [16]byte
	for i := range 16 {
		distID[i] = byte(distributionID.bytes[i])
	}

	// Serialize the borrowed C pointer to bytes — pass directly to store
	var buf C.SignalOwnedBuffer
	if err := wrapError(C.signal_sender_key_record_serialize(&buf, C.SignalConstPointerSenderKeyRecord{raw: record})); err != nil {
		return -1
	}
	data := freeOwnedBuffer(buf)

	err := store.StoreSenderKey(addr, distID, data)
	addr.ptr = nil
	if err != nil {
		return -1
	}
	return 0
}

// --- Store wrapper constructors ---

func wrapSessionStore(store SessionStore) (*C.SignalSessionStore, func()) {
	ctx := savePointer(store)
	value := C.makeSessionStore(ctx)
	cStore := &value
	// Pin the C struct so GC doesn't move it during Rust callbacks
	var pinner runtime.Pinner
	pinner.Pin(cStore)
	return cStore, func() {
		pinner.Unpin()
		deletePointer(ctx)
	}
}

func wrapIdentityKeyStore(store IdentityKeyStore) (*C.SignalIdentityKeyStore, func()) {
	ctx := savePointer(store)
	value := C.makeIdentityKeyStore(ctx)
	cStore := &value
	// Pin the C struct so GC doesn't move it during Rust callbacks
	var pinner runtime.Pinner
	pinner.Pin(cStore)
	return cStore, func() {
		pinner.Unpin()
		deletePointer(ctx)
	}
}

func wrapPreKeyStore(store PreKeyStore) (*C.SignalPreKeyStore, func()) {
	ctx := savePointer(store)
	value := C.makePreKeyStore(ctx)
	cStore := &value
	// Pin the C struct so GC doesn't move it during Rust callbacks
	var pinner runtime.Pinner
	pinner.Pin(cStore)
	return cStore, func() {
		pinner.Unpin()
		deletePointer(ctx)
	}
}

func wrapSignedPreKeyStore(store SignedPreKeyStore) (*C.SignalSignedPreKeyStore, func()) {
	ctx := savePointer(store)
	value := C.makeSignedPreKeyStore(ctx)
	cStore := &value
	// Pin the C struct so GC doesn't move it during Rust callbacks
	var pinner runtime.Pinner
	pinner.Pin(cStore)
	return cStore, func() {
		pinner.Unpin()
		deletePointer(ctx)
	}
}

func wrapKyberPreKeyStore(store KyberPreKeyStore) (*C.SignalKyberPreKeyStore, func()) {
	ctx := savePointer(store)
	value := C.makeKyberPreKeyStore(ctx)
	cStore := &value
	// Pin the C struct so GC doesn't move it during Rust callbacks
	var pinner runtime.Pinner
	pinner.Pin(cStore)
	return cStore, func() {
		pinner.Unpin()
		deletePointer(ctx)
	}
}

func wrapSenderKeyStore(store SenderKeyStore) (*C.SignalSenderKeyStore, func()) {
	ctx := savePointer(store)
	value := C.makeSenderKeyStore(ctx)
	cStore := &value
	// Pin the C struct so GC doesn't move it during Rust callbacks
	var pinner runtime.Pinner
	pinner.Pin(cStore)
	return cStore, func() {
		pinner.Unpin()
		deletePointer(ctx)
	}
}
