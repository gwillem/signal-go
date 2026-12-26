package libsignal

/*
#include "libsignal-ffi.h"
#include <stdlib.h>
*/
import "C"
import "unsafe"

const (
	EnvironmentStaging = 0
	// EnvironmentProduction is Signal's production environment.
	EnvironmentProduction = 1
	// BuildVariantProduction is the production build variant.
	BuildVariantProduction = 0
)

// TokioAsyncContext wraps a Rust tokio runtime for async FFI operations.
type TokioAsyncContext struct {
	ptr *C.SignalTokioAsyncContext
}

// NewTokioAsyncContext creates a new tokio async runtime.
func NewTokioAsyncContext() (*TokioAsyncContext, error) {
	var out C.SignalMutPointerTokioAsyncContext
	if err := wrapError(C.signal_tokio_async_context_new(&out)); err != nil {
		return nil, err
	}
	return trackOwned(&TokioAsyncContext{ptr: out.raw}), nil
}

// Destroy frees the underlying tokio runtime.
func (t *TokioAsyncContext) Destroy() {
	if t.ptr != nil {
		C.signal_tokio_async_context_destroy(C.SignalMutPointerTokioAsyncContext{raw: t.ptr})
		releaseOwned(t)
		t.ptr = nil
	}
}

// ConnectionManager wraps a libsignal connection manager for network operations.
type ConnectionManager struct {
	ptr *C.SignalConnectionManager
}

// NewConnectionManager creates a new connection manager for the given environment.
// The userAgent string identifies this client to the server.
func NewConnectionManager(env uint8, userAgent string) (*ConnectionManager, error) {
	// Create an empty remote config map (required by the API).
	var configMap C.SignalMutPointerBridgedStringMap
	if err := wrapError(C.signal_bridged_string_map_new(&configMap, 0)); err != nil {
		return nil, err
	}
	// connection_manager_new takes ownership of configMap — don't destroy it.

	cAgent := C.CString(userAgent)
	defer C.free(unsafe.Pointer(cAgent))

	var out C.SignalMutPointerConnectionManager
	if err := wrapError(C.signal_connection_manager_new(
		&out,
		C.uint8_t(env),
		(*C.int8_t)(unsafe.Pointer(cAgent)),
		configMap,
		C.uint8_t(BuildVariantProduction),
	)); err != nil {
		// On failure, Rust did not take ownership — free the map ourselves.
		C.signal_bridged_string_map_destroy(configMap)
		return nil, err
	}
	return trackOwned(&ConnectionManager{ptr: out.raw}), nil
}

// Destroy frees the underlying connection manager.
func (cm *ConnectionManager) Destroy() {
	if cm.ptr != nil {
		C.signal_connection_manager_destroy(C.SignalMutPointerConnectionManager{raw: cm.ptr})
		releaseOwned(cm)
		cm.ptr = nil
	}
}

// SetTLSProxy configures the same Signal TLS tunnel used for the Go HTTP transport.
func (cm *ConnectionManager) SetTLSProxy(host string, port uint16) error {
	scheme := C.CString("org.signal.tls")
	defer C.free(unsafe.Pointer(scheme))
	name := C.CString(host)
	defer C.free(unsafe.Pointer(name))
	var proxy C.SignalMutPointerConnectionProxyConfig
	if err := wrapError(C.signal_connection_proxy_config_new(&proxy, (*C.int8_t)(unsafe.Pointer(scheme)), (*C.int8_t)(unsafe.Pointer(name)), C.int32_t(port), nil, nil)); err != nil {
		return err
	}
	defer C.signal_connection_proxy_config_destroy(proxy)
	return wrapError(C.signal_connection_manager_set_proxy(C.SignalConstPointerConnectionManager{raw: cm.ptr}, C.SignalConstPointerConnectionProxyConfig{raw: proxy.raw}))
}
