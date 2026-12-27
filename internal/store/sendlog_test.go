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

func TestGroupSendLogScopeAndCleanup(t *testing.T) {
	s := tempStore(t)
	now := uint64(time.Now().UnixMilli())
	if _, err := s.saveIdentity("alice", []byte("original")); err != nil {
		t.Fatal(err)
	}
	targets := map[string][]int{"alice": {1, 2}, "bob": {1}}
	msg := GroupSend{Distribution: "dist", Content: []byte("group message"), Urgent: true}
	if err := s.RememberGroupSent(targets, now, msg); err != nil {
		t.Fatal(err)
	}
	if err := s.RememberGroupSent(map[string][]int{"eve": {1}}, now, msg); err == nil {
		t.Fatal("merged conflicting sends")
	}
	check := func(id string, device uint32, want int) {
		t.Helper()
		got, err := s.GroupSends(id, device, now)
		if err != nil || len(got) != want || want > 0 && (!got[0].Urgent || string(got[0].Content) != "group message" || got[0].Distribution != "dist") {
			t.Fatal(id, device, got, err)
		}
	}
	count := func(want int) {
		t.Helper()
		var n int
		if err := s.db.QueryRow("SELECT count(*) FROM group_send_payload").Scan(&n); err != nil || n != want {
			t.Fatal(n, err)
		}
	}
	count(1)
	check("eve", 1, 0)
	check("bob", 2, 0)
	check("bob", 1, 1)
	if err := s.Delivered("alice", 1, []uint64{now}); err != nil {
		t.Fatal(err)
	}
	check("alice", 1, 0)
	check("alice", 2, 1)
	if _, err := s.saveIdentity("alice", []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	check("alice", 2, 0)
	count(1)
	if err := s.Delivered("bob", 1, []uint64{now}); err != nil {
		t.Fatal(err)
	}
	count(0)
	if err := s.SaveGroup(&Group{GroupID: "id", MasterKey: make([]byte, 32), DistributionID: msg.Distribution}); err != nil {
		t.Fatal(err)
	}
	if err := s.RememberGroupSent(targets, now, msg); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteGroup("id"); err != nil {
		t.Fatal(err)
	}
	count(0)
}
