package signalservice

import (
	"bytes"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto/svr2"
	"github.com/gwillem/signal-go/internal/signalcrypto"
)

func TestPINBackupSequence(t *testing.T) {
	normalized := signalcrypto.NormalizePIN(" ۱۲٣4 ")
	if string(normalized) != "1234" || string(signalcrypto.NormalizePIN(" é٢ ")) != "e\u0301٢" {
		t.Fatal("PIN normalization")
	}
	id, err := hex.DecodeString(svrEnclaves[0])
	if err != nil {
		t.Fatal(err)
	}
	var saved []byte
	var calls int
	exchange := func(req *svr2.Request) (*svr2.Response, error) {
		calls++
		switch calls {
		case 1:
			b := req.GetBackup()
			if b == nil || len(b.Pin) != 32 || len(b.Data) != 48 || b.MaxTries != 10 {
				t.Fatal("bad backup")
			}
			saved = bytes.Clone(b.Data)
			return &svr2.Response{Inner: &svr2.Response_Backup{Backup: &svr2.BackupResponse{Status: svr2.BackupResponse_OK}}}, nil
		case 2:
			if !bytes.Equal(saved, req.GetExpose().GetData()) {
				t.Fatal("exposed data differs")
			}
			return &svr2.Response{Inner: &svr2.Response_Expose{Expose: &svr2.ExposeResponse{Status: svr2.ExposeResponse_OK}}}, nil
		default:
			if req.GetDelete() == nil {
				t.Fatal("missing deletion")
			}
			return &svr2.Response{Inner: &svr2.Response_Delete{Delete: &svr2.DeleteResponse{}}}, nil
		}
	}
	if err = updateEnclave(exchange, "test", id, normalized, make([]byte, 32), false); err != nil {
		t.Fatal(err)
	}
	if err = updateEnclave(exchange, "test", id, nil, nil, true); err != nil || calls != 3 {
		t.Fatal(err, calls)
	}
}

func TestPINFailure(t *testing.T) {
	if err := backupPIN(func(req *svr2.Request) (*svr2.Response, error) {
		if req.GetBackup() == nil {
			t.Fatal("expose after failed backup")
		}
		return &svr2.Response{}, nil
	}, [32]byte{}, nil); err == nil {
		t.Fatal("accepted rejected backup")
	}
	if _, err := libsignal.SVR2Request(make([]byte, 32), []byte("invalid"), []byte("request"), func([]byte) ([]byte, error) { t.Fatal("sent data without attestation"); return nil, nil }); err == nil {
		t.Fatal("accepted invalid attestation")
	}
	if err := (&Service{localDeviceID: 2}).ChangePIN(t.Context(), "1234", false, nil); err == nil {
		t.Fatal("linked device changed PIN")
	}
}

func TestSVR2Measurements(t *testing.T) {
	// Release consumers may have only the archive. CI with the submodule
	// initialized also checks the configured enclave measurements.
	data, err := os.ReadFile("../../build/libsignal/rust/attest/src/constants.rs")
	if os.IsNotExist(err) {
		t.Skip("no source checkout")
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range svrEnclaves {
		if !strings.Contains(string(data), id) {
			t.Fatal("review production SVR2 enclave pins")
		}
	}
}

func TestSVRRecoveryRecord(t *testing.T) {
	key := [32]byte{1, 2, 3}
	master := [32]byte{7, 8, 9}
	record := signalcrypto.WrapSVRKey(key, master)
	got, err := signalcrypto.UnwrapSVRKey(key, record)
	if err != nil || got != master {
		t.Fatal(err)
	}
	record[17] ^= 1
	if got, err = signalcrypto.UnwrapSVRKey(key, record); err == nil || got != [32]byte{} {
		t.Fatal("accepted altered record")
	}
}
