package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/signalservice"
)

func TestCommandErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{errors.New("unknown account +12025550429"), 1},
		{&libsignal.Error{Code: libsignal.ErrorInternal}, 2},
		{signalservice.ErrUnregistered, 3},
		{&libsignal.Error{Code: libsignal.ErrorUntrustedIdentity}, 4},
		{&libsignal.Error{Code: libsignal.ErrorRateLimited}, 5},
		{signalservice.ErrCaptchaRejected, 6},
	} {
		err := fmt.Errorf("command: %w", tc.err)
		if got := exitCode(err); got != tc.code {
			t.Fatalf("%v: %d", err, got)
		}
		rpcCode := -tc.code
		if tc.code == 2 {
			rpcCode = -32603
		}
		part := commandError(7, empty(), err)["error"].(object)
		if part["code"] != rpcCode || part["data"] != nil {
			t.Fatal(part)
		}
	}
	seconds := int64(10)
	row := object{}
	setSendFailure(row, &signalservice.RateLimitError{Status: 428, Token: "challenge", RetryAfterSeconds: &seconds})
	if row["type"] != "RATE_LIMIT_FAILURE" || row["token"] != "challenge" || row["retryAfterSeconds"] != seconds {
		t.Fatal(row)
	}
}

func TestRPCSendFailurePreservesResponse(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	a := &app{dir: testDir(t), id: testACI, proxy: client.WithAPIURL(srv.URL)}
	defer a.close()
	peer := rpcPeer{server: &server{app: a}}
	result := peer.dispatch(t.Context(), []byte(`{"jsonrpc":"2.0","id":9,"method":"send","params":{"recipient":["00000000-0000-4000-8000-000000000002"],"message":"test"}}`)).(object)
	e, ok := result["error"].(object)
	if !ok || e["code"] != -3 || e["data"] == nil {
		t.Fatal(result)
	}
	response := e["data"].(object)["response"].(object)
	rows := response["results"].([]object)
	if response["timestamp"] == nil || len(rows) != 1 || rows[0]["type"] != "UNREGISTERED_FAILURE" {
		t.Fatal(response)
	}
}
