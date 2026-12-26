//go:build ffitrack

package libsignal_test

import (
	"testing"

	"github.com/gwillem/signal-go/internal/ffitest"
)

func TestMain(m *testing.M) { ffitest.Run(m) }
