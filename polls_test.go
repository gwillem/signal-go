package signal

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
)

func TestPollContent(t *testing.T) {
	dm := pollContent(Poll{Question: "Q", Options: []string{"a", "b"}}).DataMessage
	p := dm.GetPollCreate()
	// Signal-Android rejects a poll without an explicit allowMultiple.
	if p.GetQuestion() != "Q" || !slices.Equal(p.Options, []string{"a", "b"}) || p.AllowMultiple == nil || p.GetAllowMultiple() {
		t.Fatal("wrong poll", p)
	}
	if dm.GetRequiredProtocolVersion() != uint32(proto.DataMessage_POLLS) {
		t.Fatal("wrong protocol version")
	}
}

func TestSendPollRejectsInvalidPolls(t *testing.T) {
	c := setupTestClient(t, "http://127.0.0.1:1")
	defer c.Close() //nolint:errcheck
	for _, p := range []Poll{
		{Options: []string{"a", "b"}},
		{Question: "Q", Options: []string{"a"}},
		{Question: "Q", Options: make([]string, 11)},
		{Question: "Q", Options: []string{"a", ""}},
	} {
		if err := c.SendPoll(context.Background(), importACI, false, p, 1); err == nil || !strings.Contains(err.Error(), "poll") {
			t.Fatalf("accepted %+v: %v", p, err)
		}
	}
}

func TestProfileName(t *testing.T) {
	key := make([]byte, 32)
	cipher, err := signalcrypto.NewProfileCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	name, err := cipher.EncryptString("Jan\x00Jansen", signalcrypto.GetTargetNameLength("Jan\x00Jansen"))
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write([]byte(`{"name":"` + base64.StdEncoding.EncodeToString(name) + `"}`)) //nolint:errcheck
	}))
	defer srv.Close()
	c := setupTestClient(t, srv.URL)
	defer c.Close() //nolint:errcheck
	if err := c.store.SaveContact(&store.Contact{ACI: importACI, ProfileKey: key}); err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second call uses the cache
		got, err := c.ProfileName(context.Background(), importACI)
		if err != nil || got != "Jan Jansen" {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	if requests.Load() != 1 {
		t.Fatal("profile fetched", requests.Load(), "times")
	}
	const other = "b1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	if err := c.store.SaveContact(&store.Contact{ACI: other, ProfileKey: key}); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.ProfileName(canceled, other); !errors.Is(err, context.Canceled) {
		t.Fatal("lost the cause of a failed fetch:", err)
	}
	if _, err := c.ProfileName(context.Background(), "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"); err == nil {
		t.Fatal("expected an error for an unknown contact")
	}
}
