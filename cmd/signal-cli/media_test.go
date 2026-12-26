package main

import (
	"encoding/base64"
	"testing"
)

func TestMediaMetadata(t *testing.T) {
	if !validBlurHash("LEHV6nWB2yk8pyo0adR*.7kCMdnj") || validBlurHash("bad") {
		t.Fatal("BlurHash validation")
	}
	for _, bad := range []string{"0x3", "1x", "5x-2", "01x1", "5x2560000000"} {
		if _, _, err := imageSize(nil, bad); err == nil {
			t.Error("accepted", bad)
		}
	}
	if w, h, err := imageSize(nil, "300x100"); err != nil || w != 300 || h != 100 {
		t.Fatal(w, h, err)
	}
	for _, obj := range []object{{"previewImage": "/private/file"}, {"quoteAttachment": "image/png:test:/private/file"}} {
		if _, err := rpcOptions("send", obj); err == nil {
			t.Fatal("local RPC file accepted")
		}
	}
}
func TestStoryAndQuote(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	group := base64.StdEncoding.EncodeToString(make([]byte, 32))
	resolve := func(string) (string, error) { return id, nil }
	msg, err := makeContent("send", options{"message": {"test"}, "story-author": {id}, "story-timestamp": {"100"}, "quote-author": {id}, "quote-timestamp": {"99"}, "quote-group-id": {group}}, resolve)
	if err != nil || msg.GetDataMessage().GetStoryContext().GetSentTimestamp() != 100 || len(msg.GetDataMessage().GetQuote().GetGroupId()) != 32 {
		t.Fatal(err)
	}
	_, _, p, err := parse([]string{"send", "-e", id})
	if err != nil || !p.yes("end-session") {
		t.Fatal(err)
	}
}
