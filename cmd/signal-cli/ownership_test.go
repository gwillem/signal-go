//go:build ffitrack

package main

import (
	"testing"

	"github.com/gwillem/signal-go/internal/ffitest"
)

func TestMain(m *testing.M) { ffitest.Run(m) }
