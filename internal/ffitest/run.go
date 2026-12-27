//go:build ffitrack

// Package ffitest checks ownership of native objects at test suite shutdown.
package ffitest

import (
	"log"
	"os"
	"testing"

	"github.com/gwillem/signal-go/internal/libsignal"
)

// Run exits with a nonzero status on test failures or leaked wrappers.
func Run(m *testing.M) {
	code := m.Run()
	if libsignal.FFIReportLeaks(log.New(os.Stderr, "", 0)) != 0 {
		code = 1
	}
	os.Exit(code)
}
