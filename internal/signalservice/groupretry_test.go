package signalservice

import (
	"context"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func TestSenderKeyRetry(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "retry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	me, peer := uuid.NewString(), uuid.NewString()
	key := func() *libsignal.PrivateKey {
		k, err := libsignal.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		return k
	}
	if err := st.SetIdentity(key(), 1); err != nil {
		t.Fatal(err)
	}
	peerKey := key()
	s := NewService(ServiceConfig{Store: st, LocalACI: me, LocalDeviceID: 1, SendLog: true})
	s.sender.getSenderCertificate = nil
	s.sender.getPreKeys = func(_ context.Context, id string, device int) (*PreKeyResponse, error) {
		if id != peer {
			t.Fatal("unexpected recipient")
		}
		resp := makeTestPreKeys(t, peerKey, device, 2)
		return &resp, nil
	}
	g, _, err := groupParams(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	dist := uuid.New()
	g.DistributionID = dist.String()
	if err := st.SaveGroup(g); err != nil {
		t.Fatal(err)
	}
	ts := uint64(time.Now().UnixMilli())
	msg := &proto.Content{DataMessage: &proto.DataMessage{Timestamp: &ts, Body: pb.String("original"), GroupV2: &proto.GroupContextV2{MasterKey: g.MasterKey}}}
	raw, err := pb.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RememberGroupSent(map[string][]int{peer: {1}}, ts, store.GroupSend{Distribution: g.DistributionID, Content: raw}); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkSenderKeySharedWith(dist, []string{peer + ".1", peer + ".2"}); err != nil {
		t.Fatal(err)
	}
	members := []string{me}
	fetches, sends := 0, 0
	s.groupSender.fetchGroupDetails = func(_ context.Context, group *store.Group) error {
		fetches++
		group.MemberACIs = members
		return nil
	}
	s.sender.sendHTTPMessage = func(_ context.Context, id string, list *outgoingMessageList) error {
		if id != peer || list.Timestamp != ts || list.Urgent || len(list.Messages) != 1 {
			t.Fatal("unexpected group resend")
		}
		sends++
		return nil
	}
	dem, err := libsignal.NewDecryptionErrorMessage(nil, libsignal.CiphertextMessageTypeSenderKey, ts, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer dem.Destroy()
	r := newTestReceiver(t, newMockDataStore(), st, "")
	r.localDeviceID = 1
	r.handleRetryReceipt = s.handleRetryReceipt
	retry := func(device uint32) {
		t.Helper()
		if _, err := r.processRetryReceipt(t.Context(), dem, peer, device); err != nil {
			t.Fatal(err)
		}
	}
	retry(1)
	if fetches != 1 || sends != 0 {
		t.Fatal("membership check failed", fetches, sends)
	}
	if got, err := st.GetSenderKeySharedWith(dist); err != nil || !slices.Equal(got, []string{peer + ".2"}) {
		t.Fatal("cleared unrelated device", got, err)
	}
	members = append(members, peer)
	retry(2)
	if fetches != 1 || sends != 0 {
		t.Fatal("retried for an unrelated device")
	}
	retry(1)
	if fetches != 2 || sends != 1 {
		t.Fatal("missing resend", fetches, sends)
	}
	if got, err := st.GetSenderKeySharedWith(dist); err != nil || !slices.Equal(got, []string{peer + ".1"}) {
		t.Fatal("did not record shared key", got, err)
	}
	if err := st.Delivered(peer, 1, []uint64{ts}); err != nil {
		t.Fatal(err)
	}
	retry(1)
	if sends != 1 || fetches != 2 {
		t.Fatal("resent delivered message")
	}
}
