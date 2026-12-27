package signalservice

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func TestStoryAudience(t *testing.T) {
	a, b, c, d := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	local := []store.Contact{{ACI: a, Name: "Allowed"}, {ACI: b, Name: "Blocked"}, {ACI: c, Name: "Hidden"}, {ACI: d}}
	records := []*proto.ContactRecord{{Aci: a, Whitelisted: true}, {Aci: b, Whitelisted: true}, {Aci: c, Whitelisted: true, HideStory: true}, {Aci: d, Whitelisted: true}, {Aci: uuid.NewString(), Whitelisted: true}}
	ids := eligibleStoryContacts("self", local, store.BlockList{b: 1}, records)
	if !slices.Equal(ids, []string{a}) {
		t.Fatal(ids)
	}
	sent := &proto.SyncMessage_Sent{StoryMessage: &proto.StoryMessage{AllowsReplies: pb.Bool(false)}}
	setStoryRecipients(sent, ids, uuid.Nil.String())
	if len(sent.StoryMessageRecipients) != 1 || sent.StoryMessageRecipients[0].GetIsAllowedToReply() || sent.StoryMessageRecipients[0].GetDestinationServiceId() != a {
		t.Fatal("incorrect story manifest")
	}
}
func TestStoryHTTP(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("story") != "true" || r.Header.Get("Authorization") != "" || r.Header.Get("Unidentified-Access-Key") != "" || r.Header.Get("Group-Send-Token") != "" {
			t.Error("wrong story authorization")
		}
		if r.URL.Path == "/v1/messages/multi_recipient" && r.URL.Query().Get("urgent") != "false" {
			t.Error("urgent story")
		}
		w.WriteHeader(200)
	}))
	defer server.Close()
	s := &Service{transport: NewTransport(server.URL, nil, nil)}
	if err := s.SendMultiRecipientMessage(t.Context(), nil, []byte("token"), 7, true, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SendSealedMessage(t.Context(), "id", &outgoingMessageList{story: true}, []byte("key")); err != nil {
		t.Fatal(err)
	}
}
