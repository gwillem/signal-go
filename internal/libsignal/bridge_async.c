#include "libsignal-ffi.h"
#include "_cgo_export.h"

// bridge_cdsi_lookup_new_complete is called by Rust when signal_cdsi_lookup_new completes.
// It extracts the raw pointer from the wrapper struct and forwards to Go.
void bridge_cdsi_lookup_new_complete(SignalFfiError *err, const SignalMutPointerCdsiLookup *result, const void *ctx) {
    SignalCdsiLookup *raw = NULL;
    if (result != NULL) {
        raw = result->raw;
    }
    goCdsiLookupNewComplete(err, raw, (void *)ctx);
}

// bridge_cdsi_response_complete is called by Rust when signal_cdsi_lookup_complete completes.
// It forwards the response pointer to Go. Go must copy data before returning since
// Rust may free the response after callback returns.
void bridge_cdsi_response_complete(SignalFfiError *err, const SignalFfiCdsiLookupResponse *result, const void *ctx) {
    goCdsiResponseComplete(err, (SignalFfiCdsiLookupResponse *)result, (void *)ctx);
}

void bridge_chat_connect_complete(SignalFfiError *err, const SignalMutPointerAuthenticatedChatConnection *result, const void *ctx) {
    goChatComplete(err, result ? result->raw : NULL, (void*)ctx);
}

void bridge_chat_complete(SignalFfiError *err, const bool *result, const void *ctx) {
    goChatComplete(err, NULL, (void*)ctx);
}

// Device administration must not consume queued messages. Drop the ack
// handle without acknowledging, so Signal can deliver on the next receive.
static int32_t chat_message(void *ctx, SignalOwnedBuffer data, uint64_t timestamp, SignalMutPointerServerMessageAck ack) {
    signal_free_buffer(data.base, data.length);
    SignalFfiError *err = signal_server_message_ack_destroy(ack);
    if (err) signal_error_free(err);
    return 0;
}
static int32_t chat_empty(void *ctx) { return 0; }
static int32_t chat_time(void *ctx, uint64_t timestamp) { return 0; }
static int32_t chat_alerts(void *ctx, SignalBytestringArray alerts) {
    signal_free_bytestring_array(alerts);
    return 0;
}
static int32_t chat_interrupted(void *ctx, SignalFfiError *err) {
    if (err) signal_error_free(err);
    return 0;
}
static void chat_destroy(void *ctx) {}

SignalFfiError* bridge_start_chat(SignalConstPointerAuthenticatedChatConnection chat) {
    static const SignalFfiChatListenerStruct listener = {
        .received_incoming_message=chat_message, .received_queue_empty=chat_empty,
        .received_server_timestamp=chat_time, .received_alerts=chat_alerts,
        .connection_interrupted=chat_interrupted, .destroy=chat_destroy
    };
    return signal_authenticated_chat_connection_init_listener(chat, (SignalConstPointerFfiChatListenerStruct){.raw=&listener});
}

void bridge_sticker_complete(SignalFfiError *err, const SignalGetStickerUploadFormsResponseFfiResult *result, const void *ctx) {
    goStickerComplete(err, (SignalGetStickerUploadFormsResponseFfiResult *)result, (void*)ctx);
}

void bridge_username_reserved(SignalFfiError *err, const SignalType_FixedArray32_uint8_t *hash, const void *ctx) {
    goUsernameResult(err, (void*)hash, 32, (void*)ctx);
}
void bridge_username_confirmed(SignalFfiError *err, const SignalUuid *id, const void *ctx) {
    goUsernameResult(err, (void*)id, 16, (void*)ctx);
}
