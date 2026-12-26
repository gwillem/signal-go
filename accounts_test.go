package signal

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/gwillem/signal-go/internal/store"
)

func TestAccountDiscoveryAndPartialContactWrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data?#")
	const aci = "eb89e098-b0fe-4b4d-b402-e32837592b52"
	path := filepath.Join(dir, aci+".db")
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("database must be private", err)
	}
	if err := st.SaveAccount(&store.Account{Number: "+12025550123", ACI: aci, Password: "private"}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", aci, "eb89e098b0fe4b4db402e32837592b52", "+12025550123"} {
		got, err := NewClient(WithDataDir(dir)).findAccount(id)
		if err != nil || got != path {
			t.Fatal(id, got, err)
		}
	}
	if err := st.SaveContact(&store.Contact{ACI: aci, ProfileKey: []byte("key")}); err != nil {
		t.Fatal(err)
	}
	if err := st.SetContactName(aci, "Example"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetContactNumber(aci, "+12025550124"); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetContactByACI(aci)
	if err != nil || got.Name != "Example" || got.Number != "+12025550124" || string(got.ProfileKey) != "key" {
		t.Fatal(got, err)
	}
}

func TestSeparateRegistrationSteps(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/verification/session":
			w.Write([]byte(`{"id":"abc","allowedToRequestCode":true}`))
		case "POST /v1/verification/session/abc/code":
			w.Write([]byte(`{"id":"abc"}`))
		case "PUT /v1/verification/session/abc/code":
			w.Write([]byte(`{"verified":false}`))
		default:
			t.Error(r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer mock.Close()
	ctx := context.Background()
	id, err := NewClient(WithAPIURL(mock.URL)).RequestRegistration(ctx, "+12025550123", false, "")
	if err != nil || id != "abc" {
		t.Fatal(id, err)
	}
	if err := NewClient(WithAPIURL(mock.URL)).VerifyRegistration(ctx, "+12025550123", id, "123-456"); err == nil {
		t.Fatal("accepted invalid code")
	}
}
