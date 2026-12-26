package signalservice

import (
	"maps"
	"strings"
	"testing"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
)

func TestBlockedSync(t *testing.T) {
	const sender = "00000000-0000-4000-8000-000000000001"
	list := store.BlockList{sender: 10, "+12025550123": 20, strings.Repeat("ab", 32): 30}
	msg := blockMessage(list)
	if !maps.Equal(list, parseBlockList(msg)) {
		t.Fatal("timestamped block list failed")
	}
	legacy := parseBlockList(&proto.SyncMessage_Blocked{AcisBinary: msg.AcisBinary, Numbers: msg.Numbers, GroupIds: msg.GroupIds})
	if len(legacy) != 3 {
		t.Fatal("missing legacy entries")
	}
	r := newTestReceiver(t, &mockDataStore{blocked: list}, nil, "")
	for _, test := range []struct {
		id      string
		content *proto.Content
		want    bool
	}{
		{sender, &proto.Content{}, true},
		{"other", &proto.Content{TypingMessage: &proto.TypingMessage{GroupId: msg.GroupIds[0]}}, true},
		{"other", &proto.Content{}, false},
	} {
		got, err := r.blocked(test.id, test.content)
		if err != nil || got != test.want {
			t.Fatal(got, err)
		}
	}
}
