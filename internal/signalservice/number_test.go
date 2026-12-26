package signalservice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/store"
)

func TestNumberChangeAndReconciliation(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprintf("lostReply=%t", lost), func(t *testing.T) {
			st, err := store.Open(t.TempDir() + "/account.db")
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			aci, pni := uuid.NewString(), uuid.NewString()
			const old = "+12025550180"
			const next = "+12025550181"
			acct := &store.Account{Number: old, ACI: aci, PNI: uuid.NewString(), DeviceID: 1, Password: "password"}
			if err = st.SaveAccount(acct); err != nil {
				t.Fatal(err)
			}
			var applied changeNumberRequest
			var submits int
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.Path {
				case "POST /v1/verification/session":
					fmt.Fprint(w, `{"id":"test","allowedToRequestCode":true}`)
				case "POST /v1/verification/session/test/code":
					fmt.Fprint(w, `{"id":"test"}`)
				case "PUT /v1/verification/session/test/code":
					fmt.Fprint(w, `{"id":"test","verified":true}`)
				case "PUT /v2/accounts/number":
					submits++
					if _, _, ok := r.BasicAuth(); !ok {
						t.Error("missing auth")
					}
					if err := json.NewDecoder(r.Body).Decode(&applied); err != nil {
						t.Error(err)
					}
					if applied.Number != next || applied.Session != "test" || len(applied.Identity) != 33 || applied.Signed[1] == nil || applied.Kyber[1] == nil || applied.RegistrationIDs[1] == 0 || applied.Messages == nil || len(applied.Messages) > 0 {
						t.Error("bad change request")
					}
					pending, err := st.PendingNumberChange()
					if err != nil || pending == nil || len(pending.DeviceData) == 0 {
						t.Error("identity was not staged")
					}
					if lost {
						w.WriteHeader(503)
						return
					}
					json.NewEncoder(w).Encode(primaryRegistrationResponse{UUID: aci, PNI: pni, Number: next})
				case "GET /v1/accounts/whoami":
					json.NewEncoder(w).Encode(primaryRegistrationResponse{UUID: aci, PNI: pni, Number: next})
				default:
					t.Error(r.Method, r.URL.Path)
					w.WriteHeader(404)
				}
			}))
			defer server.Close()
			s := NewService(ServiceConfig{APIURL: server.URL, Store: st, LocalDeviceID: 1, LocalACI: aci, Auth: BasicAuth{Username: aci + ".1", Password: "password"}})
			if err = s.StartChangeNumber(t.Context(), next, false, ""); err != nil {
				t.Fatal(err)
			}
			if err = s.FinishChangeNumber(t.Context(), old, "123456", ""); err == nil {
				t.Fatal("wrong session accepted")
			}
			err = s.FinishChangeNumber(t.Context(), next, "123-456", "")
			if lost {
				if err == nil {
					t.Fatal("expected unavailable service")
				}
				err = s.FinishChangeNumber(t.Context(), next, "123-456", "")
			}
			if err != nil {
				t.Fatal(err)
			}
			server.Close()
			stored, err := st.LoadAccount()
			if err != nil || stored.Number != next || stored.PNI != pni || stored.ACI != aci || stored.Password != "password" || !bytes.Equal(stored.PNIIdentityKeyPublic, applied.Identity) || stored.PNIRegistrationID != applied.RegistrationIDs[1] || submits != 1 {
				t.Fatal("inconsistent account after change", err)
			}
			if pending, err := st.PendingNumberChange(); pending != nil || err != nil {
				t.Fatal("pending identity retained")
			}
			spk, err := st.LoadSignedPreKey(stored.PNISignedPreKeyID)
			if err != nil || spk == nil {
				t.Fatal("missing signed prekey", err)
			}
			defer spk.Destroy()
			kpk, err := st.LoadKyberPreKey(stored.PNIKyberPreKeyID)
			if err != nil || kpk == nil {
				t.Fatal("missing Kyber prekey", err)
			}
			defer kpk.Destroy()
		})
	}
}
