package libsignal

/*
#include "libsignal-ffi.h"
#include <stdlib.h>

extern void bridge_chat_connect_complete(SignalFfiError*, const SignalMutPointerAuthenticatedChatConnection*, const void*);
extern void bridge_chat_complete(SignalFfiError*, const bool*, const void*);
extern SignalFfiError* bridge_start_chat(SignalConstPointerAuthenticatedChatConnection);

static inline SignalFfiError* bridge_connect_chat(SignalConstPointerTokioAsyncContext runtime,
    SignalConstPointerConnectionManager manager, const char* user, const char* password, uintptr_t handle, uint64_t *cancel) {
    SignalCPromiseMutPointerAuthenticatedChatConnection promise = {.complete=bridge_chat_connect_complete, .context=(const void*)handle};
    SignalBorrowedBytestringArray languages = {0};
    SignalFfiError *err = signal_authenticated_chat_connection_connect(&promise,runtime,manager,
        (const int8_t*)user,(const int8_t*)password,false,languages);
    *cancel = promise.cancellation_id;
    return err;
}

static inline SignalCPromisebool bridge_chat_promise(uintptr_t handle) {
    return (SignalCPromisebool){.complete=bridge_chat_complete, .context=(const void*)handle};
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"

	"strings"
	"time"
	"unsafe"

	"github.com/google/uuid"
)

type chatResult struct {
	data  []byte
	forms *StickerUploadForms
	ptr   *C.SignalAuthenticatedChatConnection
	err   error
}

//export goChatComplete
func goChatComplete(err *C.SignalFfiError, ptr *C.SignalAuthenticatedChatConnection, handle unsafe.Pointer) {
	ch := restorePointer(handle).(chan chatResult)
	ch <- chatResult{ptr: ptr, err: wrapError(err)}
}

type chatRuntime = C.SignalConstPointerTokioAsyncContext
type chatConnection = C.SignalConstPointerAuthenticatedChatConnection

// Retain the handle and the runtime until the completion, even if cancellation
// raced with success. A successful connect transfers ownership to the caller.
func awaitChat(ctx context.Context, runtime chatRuntime, invoke func(C.uintptr_t) (*C.SignalFfiError, C.uint64_t)) chatResult {
	if err := ctx.Err(); err != nil {
		return chatResult{err: err}
	}
	ch := make(chan chatResult, 1)
	h := savePointer(ch)
	defer deletePointer(h)
	err, cancel := invoke(C.uintptr_t(uintptr(h)))
	if err != nil {
		return chatResult{err: wrapError(err)}
	}
	select {
	case result := <-ch:
		return result
	case <-ctx.Done():
		_ = wrapError(C.signal_tokio_async_context_cancel(runtime, cancel))
		result := <-ch
		if result.err != nil {
			result.err = ctx.Err()
		}
		return result
	}
}

func chatCall(ctx context.Context, runtime chatRuntime, call func(*C.SignalCPromisebool) *C.SignalFfiError) error {
	return awaitChat(ctx, runtime, func(h C.uintptr_t) (*C.SignalFfiError, C.uint64_t) {
		promise := C.bridge_chat_promise(h)
		err := call(&promise)
		return err, promise.cancellation_id
	}).err
}

type DeviceOperation int

const (
	RenameDevice DeviceOperation = iota + 1
	RemoveDevice
	UnregisterDevice
	DeleteAccount
)

// ManageDevice runs one authenticated chat operation. This short-lived
// connection never acknowledges incoming messages on behalf of the receiver.
func ManageDevice(ctx context.Context, rt *TokioAsyncContext, manager *ConnectionManager, aci string, local int, password string, op DeviceOperation, target int, encrypted []byte) error {
	switch op {
	case RenameDevice, RemoveDevice:
		if target < 1 || target > 127 {
			return errors.New("invalid device ID")
		}
		if op == RenameDevice && len(encrypted) == 0 {
			return errors.New("missing encrypted name")
		}
	case UnregisterDevice, DeleteAccount:
	default:
		return errors.New("unknown device operation")
	}
	return withAuthenticatedChat(ctx, rt, manager, aci, local, password, func(ctx context.Context, runtime chatRuntime, chat chatConnection) error {
		return chatCall(ctx, runtime, func(p *C.SignalCPromisebool) *C.SignalFfiError {
			switch op {
			case RenameDevice:
				return C.signal_authenticated_chat_connection_set_device_name(p, runtime, chat, C.uint8_t(target), borrowedBuffer(encrypted))
			case RemoveDevice:
				return C.signal_authenticated_chat_connection_remove_device(p, runtime, chat, C.uint8_t(target))
			case DeleteAccount:
				return C.signal_authenticated_chat_connection_delete_account(p, runtime, chat)
			case UnregisterDevice:
				return C.signal_authenticated_chat_connection_clear_push_token(p, runtime, chat)
			}
			panic("invalid operation")
		})

	})
}

func withAuthenticatedChat(ctx context.Context, rt *TokioAsyncContext, manager *ConnectionManager, aci string, local int, password string, call func(context.Context, chatRuntime, chatConnection) error) error {
	id, err := uuid.Parse(aci)
	if err != nil || id == uuid.Nil || local < 1 || local > 127 || password == "" || strings.IndexByte(password, 0) >= 0 {
		return errors.New("invalid chat credentials")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	runtime := chatRuntime{raw: rt.ptr}
	user := C.CString(fmt.Sprintf("%s.%d", id, local))
	defer C.free(unsafe.Pointer(user))
	pass := C.CString(password)
	defer C.free(unsafe.Pointer(pass))
	result := awaitChat(ctx, runtime, func(h C.uintptr_t) (*C.SignalFfiError, C.uint64_t) {
		var token C.uint64_t
		e := C.bridge_connect_chat(runtime, C.SignalConstPointerConnectionManager{raw: manager.ptr}, user, pass, h, &token)
		return e, token
	})
	if result.err != nil {
		return fmt.Errorf("chat connect: %w", result.err)
	}
	if result.ptr == nil {
		return errors.New("empty chat connection")
	}
	defer func() {
		_ = wrapError(C.signal_authenticated_chat_connection_destroy(C.SignalMutPointerAuthenticatedChatConnection{raw: result.ptr}))
	}()
	chat := chatConnection{raw: result.ptr}
	if err = wrapError(C.bridge_start_chat(chat)); err != nil {
		return err
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = chatCall(cleanup, runtime, func(p *C.SignalCPromisebool) *C.SignalFfiError {
			return C.signal_authenticated_chat_connection_disconnect(p, runtime, chat)
		})
	}()
	return call(ctx, runtime, chat)
}
