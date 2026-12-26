//go:build ffitrack

package libsignal

import (
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"weak"
)

// Weak keys distinguish wrappers even when the allocator reuses addresses.
// A lost wrapper remains in this registry until reported. Tracking never
// frees native memory or extends the wrapper's lifetime.
var owned sync.Map

func trackOwned[T any](v *T) *T {
	var pcs [6]uintptr
	n := runtime.Callers(2, pcs[:])
	frames := runtime.CallersFrames(pcs[:n])
	var site strings.Builder
	fmt.Fprintf(&site, "%T", v)
	for {
		f, more := frames.Next()
		fmt.Fprintf(&site, " %s:%d", filepath.Base(f.File), f.Line)
		if !more {
			break
		}
	}
	owned.Store(weak.Make(v), site.String())
	return v
}

// releaseOwned records either destruction or transfer to a Rust callback.
func releaseOwned[T any](v *T) { owned.Delete(weak.Make(v)) }

// FFIReportLeaks returns the number of outstanding native wrappers. Invoke
// after clients have closed. A nil logger suppresses allocation-site output.
func FFIReportLeaks(logger *log.Logger) int {
	count := 0
	sites := map[string]int{}
	owned.Range(func(_, v any) bool { sites[v.(string)]++; count++; return true })
	if logger != nil {
		keys := make([]string, 0, len(sites))
		for k := range sites {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			logger.Printf("unreleased FFI allocation (%d): %s", sites[k], k)
		}
	}
	return count
}
