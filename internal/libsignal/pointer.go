package libsignal

// #include <stdlib.h>
import "C"

import (
	"runtime/cgo"
	"unsafe"
)

// Callback contexts can outlive a call into Rust. Keep only the integer
// handle in C-owned memory, never a pointer into the Go heap.
func savePointer(v any) unsafe.Pointer {
	p := C.malloc(C.size_t(unsafe.Sizeof(cgo.Handle(0))))
	*(*cgo.Handle)(p) = cgo.NewHandle(v)
	return p
}

func restorePointer(p unsafe.Pointer) any {
	return (*(*cgo.Handle)(p)).Value()
}

func deletePointer(p unsafe.Pointer) {
	(*(*cgo.Handle)(p)).Delete()
	C.free(p)
}
