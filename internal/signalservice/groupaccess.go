package signalservice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func decodeGroupAccess(g *store.Group, p libsignal.GroupSecretParams, state *proto.Group) error {
	perm := func(admin bool) string {
		if admin {
			return "ONLY_ADMINS"
		}
		return "EVERY_MEMBER"
	}
	access := state.GetAccessControl()
	g.PermissionAddMember = perm(access.GetMembers() == proto.AccessControl_ADMINISTRATOR)
	g.PermissionEditDetails = perm(access.GetAttributes() == proto.AccessControl_ADMINISTRATOR)
	g.PermissionSendMessage = perm(state.AnnouncementsOnly)
	g.Terminated = state.Terminated
	g.InviteLink = ""
	if link := access.GetAddFromInviteLink(); (link == proto.AccessControl_ANY || link == proto.AccessControl_ADMINISTRATOR) && len(state.InviteLinkPassword) == 16 {
		raw, err := pb.Marshal(&proto.GroupInviteLink{Contents: &proto.GroupInviteLink_ContentsV1{ContentsV1: &proto.GroupInviteLink_GroupInviteLinkContentsV1{GroupMasterKey: g.MasterKey, InviteLinkPassword: state.InviteLinkPassword}}})
		if err != nil {
			return err
		}
		g.InviteLink = "https://signal.group/#" + base64.RawURLEncoding.EncodeToString(raw)
	}
	id := func(raw []byte) string {
		if len(raw) != 65 {
			return ""
		}
		plain, err := p.DecryptServiceID([65]byte(raw))
		if err != nil {
			return ""
		}
		if plain[0] == 0 {
			return serviceID(plain[1:], "")
		}
		return serviceID(plain[:], "")
	}
	g.PendingMembers = nil
	g.RequestingMembers = nil
	g.BannedMembers = nil
	for _, m := range state.MembersPendingProfileKey {
		if v := id(m.GetMember().GetUserId()); v != "" {
			g.PendingMembers = append(g.PendingMembers, v)
		}
	}
	for _, m := range state.MembersPendingAdminApproval {
		if v := id(m.UserId); v != "" {
			g.RequestingMembers = append(g.RequestingMembers, v)
		}
	}
	for _, m := range state.MembersBanned {
		if v := id(m.UserId); v != "" {
			g.BannedMembers = append(g.BannedMembers, v)
		}
	}
	g.Labels = map[string][2]string{}
	for _, m := range state.Members {
		if len(m.LabelEmoji)+len(m.LabelString) == 0 {
			continue
		}
		var label [2]string
		for i, data := range [][]byte{m.LabelEmoji, m.LabelString} {
			if len(data) > 0 {
				if b, e := p.DecryptBlob(data); e == nil {
					label[i] = string(b)
				}
			}
		}
		g.Labels[id(m.UserId)] = label
	}
	return nil
}

func parseGroupInvite(link string) ([]byte, []byte, error) {
	invalid := errors.New("invalid Signal group invite link")
	u, err := url.Parse(link)
	if err != nil || u.Host != "signal.group" || u.User != nil || (u.Scheme != "https" && u.Scheme != "sgnl") || (u.Path != "" && u.Path != "/") {
		return nil, nil, invalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(u.Fragment, "="))
	var invite proto.GroupInviteLink
	if err != nil || pb.Unmarshal(raw, &invite) != nil {
		return nil, nil, invalid
	}
	v := invite.GetContentsV1()
	if len(v.GetGroupMasterKey()) != 32 || len(v.GetInviteLinkPassword()) != 16 {
		return nil, nil, invalid
	}
	return v.GroupMasterKey, v.InviteLinkPassword, nil
}

func (s *Service) groupMember(ctx context.Context, p libsignal.GroupSecretParams, aci string, role proto.Member_Role) (*proto.Member, error) {
	id, err := uuid.Parse(aci)
	if err != nil {
		return nil, err
	}
	var key []byte
	if aci == s.localACI {
		acct, err := s.store.LoadAccount()
		if err != nil {
			return nil, err
		}
		if acct == nil || len(acct.ProfileKey) != 32 {
			return nil, errors.New("account has no profile key")
		}
		key = acct.ProfileKey
	} else {
		c, err := s.store.GetContactByACI(aci)
		if err != nil {
			return nil, err
		}
		if c == nil || len(c.ProfileKey) != 32 {
			encrypted, err := encryptMember(p, aci)
			return &proto.Member{UserId: encrypted, Role: role}, err
		}
		key = c.ProfileKey
	}
	version, err := libsignal.ProfileKeyGetVersion(key, aci)
	if err != nil {
		return nil, err
	}
	presentation, err := p.GroupPresentation(groupServerParams(s.staging()), id, key, func(request []byte) ([]byte, error) {
		path := fmt.Sprintf("/v1/profile/%s/%s/%x?credentialType=expiringProfileKey", aci, version, request)
		data, status, err := s.transport.Get(ctx, path, &s.auth)
		if err != nil {
			return nil, err
		}
		if status != 200 {
			return nil, fmt.Errorf("fetch profile credential: status %d", status)
		}
		var profile struct{ Credential []byte }
		if err = json.Unmarshal(data, &profile); err != nil {
			return nil, err
		}
		return profile.Credential, nil
	})
	if err != nil {
		return nil, fmt.Errorf("group member credential: %w", err)
	}
	return &proto.Member{Role: role, Presentation: presentation}, nil
}

func encryptMember(p libsignal.GroupSecretParams, aci string) ([]byte, error) {
	id, err := aciToServiceID(strings.TrimPrefix(aci, "PNI:"))
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(aci, "PNI:") {
		id[0] = 1
	}
	return p.EncryptServiceID(id)
}
