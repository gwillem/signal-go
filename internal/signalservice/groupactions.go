package signalservice

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
)

func (u GroupUpdate) validate() error {
	for _, v := range []string{u.AddPermission, u.EditPermission, u.SendPermission} {
		if v != "" && v != "every-member" && v != "only-admins" {
			return fmt.Errorf("invalid group permission %q", v)
		}
	}
	switch u.Link {
	case "", "enabled", "enabled-with-approval", "disabled":
	default:
		return errors.New("invalid group link state")
	}
	if len(u.Avatar) > maxAvatar {
		return errors.New("avatar too large")
	}
	if u.Name != nil && *u.Name == "" {
		return errors.New("group name cannot be empty")
	}
	if u.Delete && !u.Quit {
		return errors.New("delete requires quit")
	}
	return nil
}

func (s *Service) groupActions(ctx context.Context, g *store.Group, p libsignal.GroupSecretParams, u GroupUpdate) (*proto.GroupChange_Actions, error) {
	a := &proto.GroupChange_Actions{}
	if u.Terminate {
		a.TerminateGroup = &proto.GroupChange_Actions_TerminateGroupAction{}
		return a, nil
	}
	if u.Quit {
		if len(g.AdminACIs) == 1 && g.AdminACIs[0] == s.localACI && len(g.MemberACIs) > 1 && len(u.Admins) == 0 {
			return nil, errors.New("promote another admin before leaving")
		}
		u.Remove = []string{s.localACI}
	}
	if u.Name != nil {
		data, err := groupAttribute(p, &proto.GroupAttributeBlob{Content: &proto.GroupAttributeBlob_Title{Title: *u.Name}})
		if err != nil {
			return nil, err
		}
		a.ModifyTitle = &proto.GroupChange_Actions_ModifyTitleAction{Title: data}
	}
	if u.Description != nil {
		data, err := groupAttribute(p, &proto.GroupAttributeBlob{Content: &proto.GroupAttributeBlob_DescriptionText{DescriptionText: *u.Description}})
		if err != nil {
			return nil, err
		}
		a.ModifyDescription = &proto.GroupChange_Actions_ModifyDescriptionAction{Description: data}
	}
	if u.Expiration != nil {
		data, err := groupAttribute(p, &proto.GroupAttributeBlob{Content: &proto.GroupAttributeBlob_DisappearingMessagesDuration{DisappearingMessagesDuration: *u.Expiration}})
		if err != nil {
			return nil, err
		}
		a.ModifyDisappearingMessageTimer = &proto.GroupChange_Actions_ModifyDisappearingMessageTimerAction{Timer: data}
	}
	if u.Avatar != nil {
		a.ModifyAvatar = &proto.GroupChange_Actions_ModifyAvatarAction{}
		if len(u.Avatar) > 0 {
			data, err := groupAttribute(p, &proto.GroupAttributeBlob{Content: &proto.GroupAttributeBlob_Avatar{Avatar: u.Avatar}})
			if err != nil {
				return nil, err
			}
			var f proto.AvatarUploadAttributes
			if err = s.groupRequest(ctx, p, "GET", "avatar/form", nil, &f); err != nil {
				return nil, err
			}
			form := cdnForm{Key: f.Key, Credential: f.Credential, ACL: f.Acl, Algorithm: f.Algorithm, Date: f.Date, Policy: f.Policy, Signature: f.Signature}
			if err = s.uploadCDN0(ctx, form, "application/octet-stream", data); err != nil {
				return nil, err
			}
			a.ModifyAvatar.Avatar = f.Key
		}
	}
	if u.ResetLink || (g.InviteLink == "" && u.Link != "" && u.Link != "disabled") {
		password := make([]byte, 16)
		rand.Read(password)
		a.ModifyInviteLinkPassword = &proto.GroupChange_Actions_ModifyInviteLinkPasswordAction{InviteLinkPassword: password}
	}
	if u.Link != "" {
		rights := map[string]proto.AccessControl_AccessRequired{"enabled": proto.AccessControl_ANY, "enabled-with-approval": proto.AccessControl_ADMINISTRATOR, "disabled": proto.AccessControl_UNSATISFIABLE}
		a.ModifyAddFromInviteLinkAccess = &proto.GroupChange_Actions_ModifyAddFromInviteLinkAccessControlAction{AddFromInviteLinkAccess: rights[u.Link]}
	}
	perm := func(v string) proto.AccessControl_AccessRequired {
		if v == "only-admins" {
			return proto.AccessControl_ADMINISTRATOR
		}
		return proto.AccessControl_MEMBER
	}
	if u.AddPermission != "" {
		a.ModifyMemberAccess = &proto.GroupChange_Actions_ModifyMembersAccessControlAction{MembersAccess: perm(u.AddPermission)}
	}
	if u.EditPermission != "" {
		a.ModifyAttributesAccess = &proto.GroupChange_Actions_ModifyAttributesAccessControlAction{AttributesAccess: perm(u.EditPermission)}
	}
	if u.SendPermission != "" {
		a.ModifyAnnouncementsOnly = &proto.GroupChange_Actions_ModifyAnnouncementsOnlyAction{AnnouncementsOnly: u.SendPermission == "only-admins"}
	}
	if u.Label != nil || u.LabelEmoji != nil {
		id, err := encryptMember(p, s.localACI)
		if err != nil {
			return nil, err
		}
		label := g.Labels[s.localACI]
		if u.Label != nil {
			label[1] = *u.Label
		}
		if u.LabelEmoji != nil {
			label[0] = *u.LabelEmoji
		}
		change := &proto.GroupChange_Actions_ModifyMemberLabelAction{UserId: id}
		if label[0] != "" {
			change.LabelEmoji, err = p.EncryptBlob([]byte(label[0]))
			if err != nil {
				return nil, err
			}
		}
		if label[1] != "" {
			change.LabelString, err = p.EncryptBlob([]byte(label[1]))
			if err != nil {
				return nil, err
			}
		}
		a.ModifyMemberLabels = []*proto.GroupChange_Actions_ModifyMemberLabelAction{change}
	}
	if err := s.membershipActions(ctx, g, p, u, a); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *Service) membershipActions(ctx context.Context, g *store.Group, p libsignal.GroupSecretParams, u GroupUpdate, a *proto.GroupChange_Actions) error {
	for _, id := range u.Members {
		if slices.Contains(g.MemberACIs, id) || slices.Contains(g.PendingMembers, id) {
			continue
		}
		role := proto.Member_DEFAULT
		if slices.Contains(u.Admins, id) {
			role = proto.Member_ADMINISTRATOR
		}
		if slices.Contains(g.RequestingMembers, id) {
			enc, err := encryptMember(p, id)
			if err != nil {
				return err
			}
			a.PromoteMembersPendingAdminApproval = append(a.PromoteMembersPendingAdminApproval, &proto.GroupChange_Actions_PromoteMemberPendingAdminApprovalAction{UserId: enc, Role: role})
			continue
		}
		if slices.Contains(g.BannedMembers, id) && !slices.Contains(u.Unban, id) {
			u.Unban = append(slices.Clone(u.Unban), id)
		}
		m, err := s.groupMember(ctx, p, id, role)
		if err != nil {
			return err
		}
		if len(m.Presentation) == 0 {
			self, err := encryptMember(p, s.localACI)
			if err != nil {
				return err
			}
			a.AddMembersPendingProfileKey = append(a.AddMembersPendingProfileKey, &proto.GroupChange_Actions_AddMemberPendingProfileKeyAction{Added: &proto.MemberPendingProfileKey{Member: m, AddedByUserId: self}})
		} else {
			a.AddMembers = append(a.AddMembers, &proto.GroupChange_Actions_AddMemberAction{Added: m})
		}
	}
	for _, id := range slices.Concat(u.Admins, u.Demote) {
		promote := slices.Contains(u.Admins, id)
		if !slices.Contains(g.MemberACIs, id) || slices.Contains(g.AdminACIs, id) == promote {
			continue
		}
		enc, err := encryptMember(p, id)
		if err != nil {
			return err
		}
		role := proto.Member_DEFAULT
		if promote {
			role = proto.Member_ADMINISTRATOR
		}
		a.ModifyMemberRoles = append(a.ModifyMemberRoles, &proto.GroupChange_Actions_ModifyMemberRoleAction{UserId: enc, Role: role})
	}
	for _, id := range slices.Concat(u.Ban, u.Unban) {
		ban := slices.Contains(u.Ban, id)
		if slices.Contains(g.BannedMembers, id) == ban {
			continue
		}
		enc, err := encryptMember(p, id)
		if err != nil {
			return err
		}
		if ban {
			if !slices.Contains(u.Remove, id) {
				u.Remove = append(slices.Clone(u.Remove), id)
			}
			a.AddMembersBanned = append(a.AddMembersBanned, &proto.GroupChange_Actions_AddMemberBannedAction{Added: &proto.MemberBanned{UserId: enc}})
		} else {
			a.DeleteMembersBanned = append(a.DeleteMembersBanned, &proto.GroupChange_Actions_DeleteMemberBannedAction{DeletedUserId: enc})
		}
	}
	for _, id := range u.Remove {
		enc, err := encryptMember(p, id)
		if err != nil {
			return err
		}
		switch {
		case slices.Contains(g.MemberACIs, id):
			a.DeleteMembers = append(a.DeleteMembers, &proto.GroupChange_Actions_DeleteMemberAction{DeletedUserId: enc})
		case slices.Contains(g.PendingMembers, id):
			a.DeleteMembersPendingProfileKey = append(a.DeleteMembersPendingProfileKey, &proto.GroupChange_Actions_DeleteMemberPendingProfileKeyAction{DeletedUserId: enc})
		case slices.Contains(g.RequestingMembers, id):
			a.DeleteMembersPendingAdminApproval = append(a.DeleteMembersPendingAdminApproval, &proto.GroupChange_Actions_DeleteMemberPendingAdminApprovalAction{DeletedUserId: enc})
		}
	}
	return nil
}
