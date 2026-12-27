package signalservice

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func TestVerificationSync(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	peer := uuid.New()
	r := Receiver{localACI: uuid.NewString(), dataStore: st}
	key, err := libsignal.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	raw, err := key.PublicKey.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	addr, err := libsignal.NewAddress(peer.String(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer addr.Destroy()
	if _, err := st.SaveIdentityKey(addr, raw); err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		ids, err := st.Identities(peer.String())
		if err != nil || len(ids) != 1 || ids[0].Trust != want || !bytes.Equal(ids[0].Key, raw) {
			t.Fatalf("expected unchanged key and trust %d, got %v, %v", want, ids, err)
		}
	}
	for _, verified := range []bool{true, false} {
		toPeer, toLocal, err := verificationPayloads(peer, raw, verified)
		if err != nil {
			t.Fatal(err)
		}
		var remote, local proto.Content
		if err := pb.Unmarshal(toPeer, &remote); err != nil {
			t.Fatal(err)
		}
		if err := pb.Unmarshal(toLocal, &local); err != nil {
			t.Fatal(err)
		}
		if remote.NullMessage == nil || len(remote.NullMessage.Padding) == 0 || remote.SyncMessage != nil || bytes.Contains(toPeer, raw) {
			t.Fatal("peer should receive only a padded null message")
		}
		v := local.GetSyncMessage().GetVerified()
		var null proto.NullMessage
		if v == nil || pb.Unmarshal(v.NullMessage, &null) != nil || !pb.Equal(&null, remote.NullMessage) || len(local.SyncMessage.Padding) == 0 {
			t.Fatal("linked device missing matching null message or padding")
		}
		if err := r.applyVerification(v); err != nil {
			t.Fatal(err)
		}
		if verified {
			check(store.Verified)
		} else {
			check(store.Trusted)
		}
	}
	v := &proto.Verified{DestinationAci: pb.String(peer.String()), IdentityKey: bytes.Clone(raw), State: proto.Verified_VERIFIED.Enum()}
	v.IdentityKey[1] ^= 1
	if err := r.applyVerification(v); err != nil {
		t.Fatal(err)
	}
	check(store.Trusted)
	v.IdentityKey = raw
	v.State = proto.Verified_UNVERIFIED.Enum()
	if err := r.applyVerification(v); err != nil {
		t.Fatal(err)
	}
	check(store.Untrusted)
	v.DestinationAci = &r.localACI
	if r.applyVerification(v) == nil {
		t.Fatal("accepted verification of self")
	}
	v.DestinationAci = pb.String(peer.String())
	v.State = nil
	if r.applyVerification(v) == nil {
		t.Fatal("accepted missing state")
	}
	check(store.Untrusted)
}
