package signalservice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/provisioncrypto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func TestPrimaryDeviceLink(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "primary.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	secondary, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer secondary.Destroy()
	pub, err := secondary.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Destroy()
	key, err := pub.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	account := &store.Account{DeviceID: 1, Number: "+12025550123", ACI: uuid.NewString(), PNI: uuid.NewString(), ACIIdentityKeyPrivate: make([]byte, 32), PNIIdentityKeyPrivate: make([]byte, 32), ACIIdentityKeyPublic: key, PNIIdentityKeyPublic: key, ProfileKey: make([]byte, 32)}
	if err = st.SaveAccount(account); err != nil {
		t.Fatal(err)
	}
	received := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, _, ok := r.BasicAuth(); !ok {
			t.Error("missing authentication")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/devices/provisioning/code":
			fmt.Fprint(w, `{"verificationCode":"test-code"}`)
		case "PUT /v1/provisioning/dev+id==":
			var body struct{ Body []byte }
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Error(err)
			}
			received <- body.Body
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	s := NewService(ServiceConfig{Store: st, APIURL: server.URL, LocalACI: account.ACI, LocalDeviceID: 1, Auth: BasicAuth{Username: "user", Password: "secret"}})
	uri := deviceLinkURI("dev+id==", key)
	if err = s.AddDevice(t.Context(), uri); err != nil {
		t.Fatal(err)
	}
	var env proto.ProvisionEnvelope
	if err = pb.Unmarshal(<-received, &env); err != nil {
		t.Fatal(err)
	}
	plain, err := provisioncrypto.DecryptProvisionEnvelope(secondary, env.PublicKey, env.Body)
	if err != nil {
		t.Fatal(err)
	}
	provisioned, err := provisioncrypto.ParseProvisionData(plain)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := st.LoadAccount()
	if err != nil {
		t.Fatal(err)
	}
	if provisioned.ProvisioningCode != "test-code" || provisioned.ACI != account.ACI || provisioned.PNI != account.PNI || len(saved.MasterKey) != 32 || !bytes.Equal(saved.MasterKey, provisioned.MasterKey) || provisioned.AccountEntropyPool != saved.AccountEntropyPool {
		t.Fatal("missing account data")
	}
	if err = InitPrimarySecrets(saved); err == nil {
		t.Fatal("replaced existing keys")
	}
	s.localDeviceID = 2
	if err = s.AddDevice(t.Context(), uri); err == nil {
		t.Fatal("secondary authorized another device")
	}
	for _, bad := range []string{"https://example.com", uri + "&uuid=something", deviceLinkURI("..", key), deviceLinkURI("x", key[:8])} {
		if _, _, err = parseDeviceLink(bad); err == nil {
			t.Error("accepted invalid device URI")
		}
	}
}
