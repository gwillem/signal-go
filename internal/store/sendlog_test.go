package store

import (
	"testing"
	"time"
)

func TestSendLogScopeAndCleanup(t *testing.T) {
	s := tempStore(t)
	now := uint64(time.Now().UnixMilli())
	if _, err := s.saveIdentity("alice", []byte("original")); err != nil {
		t.Fatal(err)
	}
	for _, ts := range []uint64{now, 1} {
		if err := s.RememberSent("alice", []int{1, 2}, ts, []byte("content"), true); err != nil {
			t.Fatal(err)
		}
	}
	check := func(id string, device uint32, ts uint64, want bool) {
		t.Helper()
		got, urgent, err := s.SentContent(id, device, ts)
		if err != nil || want != (string(got) == "content" && urgent) {
			t.Fatal(id, device, err)
		}
	}
	check("alice", 1, now, true)
	check("bob", 1, now, false)
	check("alice", 3, now, false)
	check("alice", 1, 1, false)
	if err := s.Delivered("alice", 1, []uint64{now}); err != nil {
		t.Fatal(err)
	}
	check("alice", 1, now, false)
	check("alice", 2, now, true)
	if _, err := s.saveIdentity("alice", []byte("different")); err != nil {
		t.Fatal(err)
	}
	check("alice", 2, now, false)
}
