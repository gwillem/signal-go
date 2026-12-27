package libsignal

/*
#include "libsignal-ffi.h"
#include <stdlib.h>
extern void bridge_username_reserved(SignalFfiError*, const SignalType_FixedArray32_uint8_t*, const void*);
extern void bridge_username_confirmed(SignalFfiError*, const SignalUuid*, const void*);

static inline SignalFfiError* reserve_names(SignalConstPointerTokioAsyncContext runtime,
    SignalConstPointerAuthenticatedChatConnection chat, const uint8_t *hashes, size_t count,
    uintptr_t h, uint64_t *cancel) {
    SignalCPromisec_uchar32 p = {.complete=bridge_username_reserved,.context=(const void*)h};
    SignalType_ConstPointer_FixedArray32_uint8_t ptrs[20];
    for (size_t i=0; i<count; i++) ptrs[i]=(const SignalType_FixedArray32_uint8_t*)(hashes+i*32);
    SignalBorrowedSliceOfPtrToc_uchar32 list={.base=ptrs,.length=count};
    SignalFfiError *err=signal_authenticated_chat_connection_reserve_username_hash(&p,runtime,chat,list);
    *cancel=p.cancellation_id;
    return err;
}
static inline SignalFfiError* confirm_name(SignalConstPointerTokioAsyncContext runtime,
    SignalConstPointerAuthenticatedChatConnection chat, const char* name, SignalBorrowedBuffer encrypted,
    uintptr_t h, uint64_t *cancel) {
    SignalCPromiseUuid p = {.complete=bridge_username_confirmed,.context=(const void*)h};
    SignalFfiError *err=signal_authenticated_chat_connection_confirm_username(&p,runtime,chat,(const int8_t*)name,encrypted,-1);
    *cancel=p.cancellation_id;
    return err;
}
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"unsafe"
)

//export goUsernameResult
func goUsernameResult(err *C.SignalFfiError, data unsafe.Pointer, n C.int, h unsafe.Pointer) {
	result := chatResult{err: wrapError(err)}
	if data != nil && result.err == nil {
		result.data = C.GoBytes(data, n)
	}
	restorePointer(h).(chan chatResult) <- result
}

func usernameCandidates(value string) ([]string, error) {
	if strings.IndexByte(value, 0) >= 0 {
		return nil, errors.New("invalid username")
	}
	if strings.Contains(value, ".") {
		return []string{value}, nil
	}
	name := C.CString(value)
	defer C.free(unsafe.Pointer(name))
	var out C.SignalBytestringArray
	if err := wrapError(C.signal_username_candidates_from(&out, (*C.int8_t)(unsafe.Pointer(name)), 3, 32)); err != nil {
		return nil, err
	}
	defer C.signal_free_bytestring_array(out)
	all, err := splitBytestringArray(out)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(all))
	for i, x := range all {
		names[i] = string(x)
	}
	return names, nil
}

func usernameLink(name string) (entropy, encrypted []byte, err error) {
	arg := C.CString(name)
	defer C.free(unsafe.Pointer(arg))
	var out C.SignalOwnedBuffer
	if err := wrapError(C.signal_username_link_create(&out, (*C.int8_t)(unsafe.Pointer(arg)), borrowedBuffer(nil))); err != nil {
		return nil, nil, err
	}
	data := freeOwnedBuffer(out)
	if len(data) <= 32 {
		return nil, nil, errors.New("invalid username link")
	}
	return data[:32:32], data[32:], nil
}

// ChangeUsername reserves one of the proposed hashes, then confirms only a
// matching name. The link's 32-byte entropy stays local. Nil requests deletion.
func ChangeUsername(ctx context.Context, rt *TokioAsyncContext, manager *ConnectionManager, aci string, local int, password string, value *string) (string, string, error) {
	var names []string
	var hashes []byte
	if value != nil {
		var err error
		names, err = usernameCandidates(*value)
		if err != nil {
			return "", "", err
		}
		if len(names) < 1 || len(names) > 20 {
			return "", "", errors.New("invalid username candidate count")
		}
		for _, name := range names {
			hash, err := UsernameHash(name)
			if err != nil {
				return "", "", err
			}
			hashes = append(hashes, hash...)
		}
	}
	var name, link string
	err := withAuthenticatedChat(ctx, rt, manager, aci, local, password, func(ctx context.Context, r chatRuntime, c chatConnection) error {
		if value == nil {
			return chatCall(ctx, r, func(p *C.SignalCPromisebool) *C.SignalFfiError {
				return C.signal_authenticated_chat_connection_delete_username_hash(p, r, c)
			})
		}
		res := awaitChat(ctx, r, func(h C.uintptr_t) (*C.SignalFfiError, C.uint64_t) {
			var cancel C.uint64_t
			e := C.reserve_names(r, c, (*C.uint8_t)(&hashes[0]), C.size_t(len(names)), h, &cancel)
			return e, cancel
		})
		if res.err != nil {
			return res.err
		}
		for i, n := range names {
			if bytes.Equal(hashes[i*32:(i+1)*32], res.data) {
				name = n
				break
			}
		}
		if name == "" {
			return errors.New("unrecognized username reservation")
		}
		entropy, cipher, err := usernameLink(name)
		if err != nil {
			return err
		}
		arg := C.CString(name)
		defer C.free(unsafe.Pointer(arg))
		res = awaitChat(ctx, r, func(h C.uintptr_t) (*C.SignalFfiError, C.uint64_t) {
			var cancel C.uint64_t
			e := C.confirm_name(r, c, arg, borrowedBuffer(cipher), h, &cancel)
			return e, cancel
		})
		if res.err != nil {
			return res.err
		}
		if len(res.data) != 16 {
			return errors.New("invalid username link handle")
		}
		link = "https://signal.me/#eu/" + base64.RawURLEncoding.EncodeToString(append(entropy, res.data...))
		return nil
	})
	return name, link, err
}
