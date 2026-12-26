package libsignal

/*
#include "libsignal-ffi.h"
extern void bridge_sticker_complete(SignalFfiError*, const SignalGetStickerUploadFormsResponseFfiResult*, const void*);
static inline SignalCPromiseGetStickerUploadFormsResponseFfiResult bridge_sticker_promise(uintptr_t handle){
 return (SignalCPromiseGetStickerUploadFormsResponseFfiResult){.complete=bridge_sticker_complete,.context=(const void*)handle};
}
*/
import "C"

import (
	"context"
	"errors"
	"unsafe"
)

type CDNForm struct{ Key, Credential, ACL, Algorithm, Date, Policy, Signature string }
type StickerUploadForms struct {
	PackID   string
	Manifest CDNForm
	Stickers []CDNForm
}

func takeUploadString(ptr *C.int8_t) string {
	if ptr == nil {
		return ""
	}
	defer C.signal_free_string(ptr)
	return C.GoString((*C.char)(unsafe.Pointer(ptr)))
}

func takeCDNForm(form C.SignalS3UploadFormInternalFfiResult) CDNForm {
	return CDNForm{Key: takeUploadString(form.key), Credential: takeUploadString(form.credential), ACL: takeUploadString(form.acl), Algorithm: takeUploadString(form.algorithm), Date: takeUploadString(form.date), Policy: takeUploadString(form.policy), Signature: takeUploadString(form.signature)}
}

//export goStickerComplete
func goStickerComplete(e *C.SignalFfiError, res *C.SignalGetStickerUploadFormsResponseFfiResult, h unsafe.Pointer) {
	result := chatResult{err: wrapError(e)}
	if res != nil {
		f := &StickerUploadForms{PackID: takeUploadString(res.pack_id), Manifest: takeCDNForm(res.manifest_upload_form)}
		forms := res.sticker_upload_forms
		for _, form := range unsafe.Slice(forms.base, int(forms.length)) {
			f.Stickers = append(f.Stickers, takeCDNForm(form))
		}
		C.signal_free_owned_buffer_of_max_aligned(C.SignalOwnedBufferOfMaxAlignedErased{base: unsafe.Pointer(forms.base), length: forms.length, size_bytes: forms.size_bytes})
		result.forms = f
	}
	restorePointer(h).(chan chatResult) <- result
}

func GetStickerUploadForms(ctx context.Context, rt *TokioAsyncContext, manager *ConnectionManager, aci string, local int, password string, count int) (*StickerUploadForms, error) {
	if count < 1 || count > 201 {
		return nil, errors.New("invalid sticker count")
	}
	var forms *StickerUploadForms
	err := withAuthenticatedChat(ctx, rt, manager, aci, local, password, func(ctx context.Context, runtime chatRuntime, chat chatConnection) error {
		result := awaitChat(ctx, runtime, func(h C.uintptr_t) (*C.SignalFfiError, C.uint64_t) {
			promise := C.bridge_sticker_promise(h)
			err := C.signal_authenticated_chat_connection_get_sticker_upload_forms(&promise, runtime, chat, C.int32_t(count))
			return err, promise.cancellation_id
		})
		if result.err != nil {
			return result.err
		}
		forms = result.forms
		if forms == nil || len(forms.Stickers) != count {
			return errors.New("unexpected sticker upload form count")
		}
		return nil
	})
	return forms, err
}
