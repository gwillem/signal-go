package signalservice

import (
	"encoding/binary"
	"testing"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

// encodeVarint encodes n as a protobuf varint.
func encodeVarint(n uint64) []byte {
	buf := make([]byte, binary.MaxVarintLen64)
	l := binary.PutUvarint(buf, n)
	return buf[:l]
}

func buildContactStream(t *testing.T, contacts ...*proto.ContactDetails) []byte {
	t.Helper()
	var out []byte
	for _, c := range contacts {
		data, err := pb.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, encodeVarint(uint64(len(data)))...)
		out = append(out, data...)
	}
	return out
}

func TestParseContactStream(t *testing.T) {
	num1 := "+15551111111"
	aci1 := "aaaa-bbbb-cccc"
	name1 := "Alice"
	num2 := "+15552222222"
	aci2 := "dddd-eeee-ffff"

	stream := buildContactStream(t,
		&proto.ContactDetails{Number: &num1, Aci: &aci1, Name: &name1},
		&proto.ContactDetails{Number: &num2, Aci: &aci2},
	)

	contacts, err := parseContactStream(stream)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 2 {
		t.Fatalf("got %d contacts, want 2", len(contacts))
	}
	if contacts[0].GetNumber() != num1 {
		t.Errorf("contact 0 number = %q, want %q", contacts[0].GetNumber(), num1)
	}
	if contacts[0].GetAci() != aci1 {
		t.Errorf("contact 0 aci = %q, want %q", contacts[0].GetAci(), aci1)
	}
	if contacts[0].GetName() != name1 {
		t.Errorf("contact 0 name = %q, want %q", contacts[0].GetName(), name1)
	}
	if contacts[1].GetNumber() != num2 {
		t.Errorf("contact 1 number = %q, want %q", contacts[1].GetNumber(), num2)
	}
	if contacts[1].GetAci() != aci2 {
		t.Errorf("contact 1 aci = %q, want %q", contacts[1].GetAci(), aci2)
	}
}

func TestParseContactStream_Empty(t *testing.T) {
	contacts, err := parseContactStream(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 0 {
		t.Fatalf("got %d contacts, want 0", len(contacts))
	}
}

func TestParseContactStream_WithAvatar(t *testing.T) {
	num := "+15553333333"
	aci := "xxxx-yyyy"
	avatarContentType := "image/jpeg"
	avatarLen := uint32(100)

	stream := buildContactStream(t,
		&proto.ContactDetails{
			Number: &num,
			Aci:    &aci,
			Avatar: &proto.ContactDetails_Avatar{
				ContentType: &avatarContentType,
				Length:      &avatarLen,
			},
		},
	)
	// Append 100 bytes of fake avatar data after the protobuf.
	stream = append(stream, make([]byte, 100)...)

	contacts, err := parseContactStream(stream)
	if err != nil {
		t.Fatal(err)
	}
	if len(contacts) != 1 {
		t.Fatalf("got %d contacts, want 1", len(contacts))
	}
	if contacts[0].GetNumber() != num {
		t.Errorf("number = %q, want %q", contacts[0].GetNumber(), num)
	}
}

func TestContactLengthOverflow(t *testing.T) {
	if _, err := parseContactStream(binary.AppendUvarint(nil, ^uint64(0))); err == nil {
		t.Fatal("accepted oversized record")
	}
}

func TestContactStreamRoundtrip(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	data, err := contactStream([]store.Contact{{ACI: id, Number: "+12025550123", Name: "Test"}})
	if err != nil {
		t.Fatal(err)
	}
	contacts, err := parseContactStream(data)
	if err != nil || len(contacts) != 1 {
		t.Fatal(err)
	}
	cd := contacts[0]
	if serviceID(cd.AciBinary, "") != id || cd.GetName() != "Test" || cd.GetNumber() != "+12025550123" {
		t.Fatal("incorrect contact")
	}
}

func TestPrimarySyncReplies(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/account.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := Service{store: st, localDeviceID: 1, localACI: "self"}
	if err := st.UpdateConfiguration(store.Configuration{ReadReceipts: pb.Bool(true)}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveStickerPack(store.StickerPack{ID: make([]byte, 16), Key: make([]byte, 32), Installed: true}); err != nil {
		t.Fatal(err)
	}
	replies, err := s.syncReplies(proto.SyncMessage_Request_CONFIGURATION)
	if err != nil || len(replies) != 2 || !replies[0].Configuration.GetReadReceipts() || len(replies[1].StickerPackOperation) != 1 {
		t.Fatal("configuration reply", err)
	}
	if err := st.SaveAccount(&store.Account{ACI: "self", DeviceID: 1, MasterKey: make([]byte, 32), AccountEntropyPool: "pool", MediaRootBackupKey: make([]byte, 32)}); err != nil {
		t.Fatal(err)
	}
	replies, err = s.syncReplies(proto.SyncMessage_Request_KEYS)
	if err != nil || len(replies) != 1 || replies[0].Keys.GetAccountEntropyPool() != "pool" || replies[0].Keys.Master != nil || len(replies[0].Keys.MediaRootBackupKey) != 32 {
		t.Fatal("keys reply", err)
	}
	for _, test := range []struct {
		local  int
		sender string
		device uint32
	}{{1, "peer", 2}, {1, "self", 1}, {1, "self", 0}, {2, "self", 3}} {
		s.localDeviceID = test.local
		if err := s.replyToSync(t.Context(), test.sender, test.device, proto.SyncMessage_Request_KEYS); err != nil {
			t.Fatal(err)
		}
	}
}
