package signalservice

import (
	"bytes"
	"path/filepath"
	"slices"
	"testing"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func TestGroupLinkAndAccess(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	password := bytes.Repeat([]byte{8}, 16)
	g, p, err := groupParams(key)
	if err != nil {
		t.Fatal(err)
	}
	state := &proto.Group{AccessControl: &proto.AccessControl{AddFromInviteLink: proto.AccessControl_ADMINISTRATOR, Members: proto.AccessControl_ADMINISTRATOR}, InviteLinkPassword: password}
	if err = decodeGroupAccess(g, p, state); err != nil {
		t.Fatal(err)
	}
	k, pw, err := parseGroupInvite(g.InviteLink)
	if err != nil || !bytes.Equal(key, k) || !bytes.Equal(password, pw) || g.PermissionAddMember != "ONLY_ADMINS" {
		t.Fatal("invite round trip", err)
	}
	for _, bad := range []string{"https://example.com/#" + "abc", "https://signal.group/#AQ", "http" + g.InviteLink[5:], "https://evil@signal.group/" + g.InviteLink[len("https://signal.group/"):]} {
		if _, _, err = parseGroupInvite(bad); err == nil {
			t.Error("accepted invalid invite")
		}
	}
	state.AccessControl.AddFromInviteLink = proto.AccessControl_UNSATISFIABLE
	if err = decodeGroupAccess(g, p, state); err != nil || g.InviteLink != "" {
		t.Fatal("disabled link still shown")
	}
}

func TestGroupChangeActions(t *testing.T) {
	g, p, err := groupParams(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	self := "abcd1234-0000-4000-8000-000000000001"
	target := "abcd1234-0000-4000-8000-000000000002"
	g.MemberACIs = []string{self, target}
	g.AdminACIs = []string{self}
	s := &Service{localACI: self}
	if _, err := s.groupActions(t.Context(), g, p, GroupUpdate{Quit: true}); err == nil {
		t.Error("last admin left")
	}
	u := GroupUpdate{Name: pb.String("new title"), Expiration: pb.Uint32(0), SendPermission: "only-admins", Ban: []string{target}, Link: "enabled"}
	a, err := s.groupActions(t.Context(), g, p, u)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.DeleteMembers) != 1 || len(a.AddMembersBanned) != 1 || !a.ModifyAnnouncementsOnly.AnnouncementsOnly || len(a.ModifyInviteLinkPassword.InviteLinkPassword) != 16 || a.ModifyDisappearingMessageTimer == nil {
		t.Fatal("missing actions")
	}
	plain, err := p.DecryptBlob(a.ModifyTitle.Title)
	var attr proto.GroupAttributeBlob
	if err != nil || pb.Unmarshal(plain, &attr) != nil || attr.GetTitle() != "new title" {
		t.Fatal("title round trip")
	}
	if err = decodeGroupAccess(g, p, &proto.Group{MembersBanned: []*proto.MemberBanned{a.AddMembersBanned[0].Added}}); err != nil || !slices.Equal(g.BannedMembers, []string{target}) {
		t.Fatal("ban round trip", err)
	}
	if err = (GroupUpdate{Link: "not-a-state"}).validate(); err == nil {
		t.Fatal("invalid link accepted")
	}
	if !slices.Equal(groupNotificationTargets(self, []string{self, target}, []string{self, "new"}, []string{"new"}), []string{target, "new"}) {
		t.Fatal("wrong notification targets")
	}
}

func TestGroupInvitation(t *testing.T) {
	g, p, err := groupParams(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(t.TempDir(), "account.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	const self = "abcd1234-0000-4000-8000-000000000001"
	const pni = "abcd1234-0000-4000-8000-000000000002"
	if err := st.SaveAccount(&store.Account{ACI: self, PNI: pni}); err != nil {
		t.Fatal(err)
	}
	s := Service{store: st, localACI: self}
	other := "abcd1234-0000-4000-8000-000000000003"
	g.PendingMembers = []string{other}
	if invite, err := s.localInvitation(g); err != nil || invite != "" {
		t.Fatal("selected another invitation", invite, err)
	}
	for _, id := range []string{"PNI:" + pni, self} {
		g.PendingMembers = append(g.PendingMembers, id)
		invite, err := s.localInvitation(g)
		if err != nil || invite != id {
			t.Fatal(invite, err)
		}
		if _, err := invitationActions(p, invite, nil, false); err == nil {
			t.Fatal("missing presentation accepted")
		}
		presentation := []byte("credential")
		a, err := invitationActions(p, invite, presentation, false)
		if err != nil {
			t.Fatal(err)
		}
		if invite == self {
			if len(a.PromoteMembersPendingProfileKey) != 1 || !bytes.Equal(a.PromoteMembersPendingProfileKey[0].Presentation, presentation) || len(a.PromoteMembersPendingPniAciProfileKey) != 0 {
				t.Fatal("wrong ACI action")
			}
		} else if len(a.PromoteMembersPendingPniAciProfileKey) != 1 || !bytes.Equal(a.PromoteMembersPendingPniAciProfileKey[0].Presentation, presentation) || len(a.PromoteMembersPendingProfileKey) != 0 {
			t.Fatal("wrong PNI action")
		}
		a, err = invitationActions(p, invite, nil, true)
		if err != nil || len(a.DeleteMembersPendingProfileKey) != 1 {
			t.Fatal("missing decline action", err)
		}
		state := &proto.Group{MembersPendingProfileKey: []*proto.MemberPendingProfileKey{{Member: &proto.Member{UserId: a.DeleteMembersPendingProfileKey[0].DeletedUserId}}}}
		decoded := new(store.Group)
		if err := decodeGroupAccess(decoded, p, state); err != nil || !slices.Equal(decoded.PendingMembers, []string{id}) {
			t.Fatal("wrong invitation revoked", err)
		}
	}
}
