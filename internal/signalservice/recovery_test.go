package signalservice

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/store"
)

func TestRecoveryRegistration(t *testing.T) {
	pool, err := libsignal.GenerateAccountEntropyPool()
	if err != nil {
		t.Fatal(err)
	}
	aci := uuid.NewString()
	master, err := libsignal.StorageMasterKey(pool)
	if err != nil {
		t.Fatal(err)
	}
	token := 12
	calls := 0
	var first primaryRegistrationRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		id, _, ok := r.BasicAuth()
		if !ok || id != aci || r.Method != "POST" || r.URL.Path != "/v1/registration" {
			t.Error("wrong endpoint or auth")
			w.WriteHeader(400)
			return
		}
		var req primaryRegistrationRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		a := req.AccountAttributes
		if req.SessionID != "" || req.TOTP == nil || *req.TOTP != token || a.DiscoverableByPhoneNumber != nil || len(req.RecoveryPassword) != 44 || req.RecoveryPassword != a.RecoveryPassword || req.PNIIdentityKey == "" || !a.Capabilities.SPQR {
			t.Error("malformed registration")
		}
		if calls == 1 {
			if a.RegistrationLock != "" {
				t.Error("unexpected registration lock")
			}
			first = req
			w.WriteHeader(423)
			return
		}
		if len(a.RegistrationLock) != 64 || first.ACIIdentityKey != req.ACIIdentityKey {
			t.Error("invalid retry")
		}
		json.NewEncoder(w).Encode(primaryRegistrationResponse{UUID: aci})
	}))
	defer srv.Close()
	prev := &store.Account{ACI: aci, ProfileKey: bytes.Repeat([]byte{9}, 32)}
	o := RegistrationOptions{Identifier: aci, RecoveryKey: pool, TOTP: &token, Previous: prev}
	reg, err := FinishRegistration(t.Context(), srv.URL, o, nil, nil)
	if err != nil || calls != 2 {
		t.Fatal(calls, err)
	}
	if reg.ACI != aci || reg.PNI != "" || len(reg.PNIIdentityKeyPrivate) > 0 || !bytes.Equal(reg.ProfileKey, prev.ProfileKey) || !bytes.Equal(reg.RecoveredMasterKey, master) || reg.AccountEntropyPool != pool {
		t.Fatal("incorrect recovered credentials")
	}
	o.RecoveryKey = strings.Repeat("!", 64)
	if _, err := FinishRegistration(t.Context(), srv.URL, o, nil, nil); err == nil || strings.Contains(err.Error(), o.RecoveryKey) || calls != 2 {
		t.Fatal("invalid key sent or disclosed")
	}
}
