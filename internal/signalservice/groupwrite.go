package signalservice

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

// GroupUpdate uses nil for fields left unchanged. Recipients are resolved ACIs.
type GroupUpdate struct {
	Name, Description                                   *string
	Avatar                                              []byte
	Expiration                                          *uint32
	Members, Remove, Admins, Demote, Ban, Unban         []string
	Link, AddPermission, EditPermission, SendPermission string
	ResetLink, Quit, Delete, Terminate                  bool
	Label, LabelEmoji                                   *string
}

type GroupResult struct {
	ID         string
	Timestamp  uint64
	Recipients []string
}

func groupParams(key []byte) (*store.Group, libsignal.GroupSecretParams, error) {
	var p libsignal.GroupSecretParams
	if len(key) != 32 {
		return nil, p, errors.New("invalid group key")
	}
	p, err := libsignal.DeriveGroupSecretParams(libsignal.GroupMasterKey(key))
	if err != nil {
		return nil, p, err
	}
	pub, err := p.GetPublicParams()
	if err != nil {
		return nil, p, err
	}
	id, err := pub.GetGroupIdentifier()
	if err != nil {
		return nil, p, err
	}
	return &store.Group{GroupID: id.String(), MasterKey: key}, p, nil
}

func groupAttribute(p libsignal.GroupSecretParams, attr *proto.GroupAttributeBlob) ([]byte, error) {
	raw, err := pb.Marshal(attr)
	if err != nil {
		return nil, err
	}
	return p.EncryptBlob(raw)
}

func (s *Service) createGroup(ctx context.Context, u GroupUpdate) (*store.Group, error) {
	if u.Name == nil || *u.Name == "" {
		return nil, errors.New("a new group requires a name")
	}
	key := make([]byte, 32)
	rand.Read(key)
	g, p, err := groupParams(key)
	if err != nil {
		return nil, err
	}
	pub, err := p.GetPublicParams()
	if err != nil {
		return nil, err
	}
	state := &proto.Group{PublicKey: pub[:], AccessControl: &proto.AccessControl{Attributes: proto.AccessControl_MEMBER, Members: proto.AccessControl_MEMBER}}
	state.Title, err = groupAttribute(p, &proto.GroupAttributeBlob{Content: &proto.GroupAttributeBlob_Title{Title: *u.Name}})
	if err != nil {
		return nil, err
	}
	var seconds uint32
	if u.Expiration != nil {
		seconds = *u.Expiration
	}
	state.DisappearingMessagesTimer, err = groupAttribute(p, &proto.GroupAttributeBlob{Content: &proto.GroupAttributeBlob_DisappearingMessagesDuration{DisappearingMessagesDuration: seconds}})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, id := range append([]string{s.localACI}, u.Members...) {
		if seen[id] {
			continue
		}
		seen[id] = true
		role := proto.Member_DEFAULT
		if id == s.localACI || slices.Contains(u.Admins, id) {
			role = proto.Member_ADMINISTRATOR
		}
		m, err := s.groupMember(ctx, p, id, role)
		if err != nil {
			return nil, err
		}
		if len(m.Presentation) == 0 {
			state.MembersPendingProfileKey = append(state.MembersPendingProfileKey, &proto.MemberPendingProfileKey{Member: m})
		} else {
			state.Members = append(state.Members, m)
		}
	}
	var resp proto.GroupResponse
	if err = s.groupRequest(ctx, p, "PUT", "", state, &resp); err != nil {
		return nil, err
	}
	if err = s.decodeGroup(g, p, &resp); err != nil {
		return nil, fmt.Errorf("group created but decoding failed: %w", err)
	}
	return g, s.store.SaveGroup(g)
}

func (s *Service) UpdateGroup(ctx context.Context, id string, u GroupUpdate) (GroupResult, error) {
	if err := u.validate(); err != nil {
		return GroupResult{}, err
	}
	var g *store.Group
	var err error
	if id == "" {
		if u.Quit || u.Terminate || u.Delete {
			return GroupResult{}, errors.New("group ID required")
		}
		g, err = s.createGroup(ctx, u)
		u.Name = nil
		u.Expiration = nil
		u.Members = nil
	} else {
		g, err = s.store.GetGroup(id)
		if err == nil && g == nil {
			err = errors.New("unknown group")
		}
		if err == nil {
			err = s.FetchGroupDetails(ctx, g)
		}
	}
	if err != nil {
		return GroupResult{}, err
	}
	if g.Terminated {
		return GroupResult{}, errors.New("group is terminated")
	}
	_, p, err := groupParams(g.MasterKey)
	if err != nil {
		return GroupResult{}, err
	}
	// Java accepts an invitation before applying any requested edits. The
	// acceptance gets its own revision and signed change. Quitting instead
	// revokes the invitation without exposing a profile credential.
	result := GroupResult{ID: g.GroupID}
	if id != "" && !slices.Contains(g.MemberACIs, s.localACI) {
		invite, err := s.localInvitation(g)
		if err != nil {
			return result, err
		}
		if invite == "" || u.Terminate {
			return result, errors.New("not a group member")
		}
		var presentation []byte
		if !u.Quit {
			m, err := s.groupMember(ctx, p, s.localACI, proto.Member_DEFAULT)
			if err != nil {
				return result, err
			}
			presentation = m.Presentation
		}
		actions, err := invitationActions(p, invite, presentation, u.Quit)
		if err != nil {
			return result, err
		}
		result, err = s.commitGroupChange(ctx, g, p, actions, u, invite)
		if err != nil || u.Quit {
			return result, err
		}
		if !slices.Contains(g.MemberACIs, s.localACI) {
			return result, errors.New("group invitation accepted but membership not confirmed")
		}
	}
	actions, err := s.groupActions(ctx, g, p, u)
	if err != nil {
		return result, err
	}
	if pb.Size(actions) == 0 {
		if id != "" {
			return result, nil
		}
		return s.notifyGroup(ctx, g, nil, nil)
	}
	return s.commitGroupChange(ctx, g, p, actions, u, "")
}

func (s *Service) localInvitation(g *store.Group) (string, error) {
	if slices.Contains(g.PendingMembers, s.localACI) {
		return s.localACI, nil
	}
	acct, err := s.store.LoadAccount()
	if err != nil {
		return "", err
	}
	if acct != nil && acct.PNI != "" && slices.Contains(g.PendingMembers, "PNI:"+acct.PNI) {
		return "PNI:" + acct.PNI, nil
	}
	return "", nil
}

func invitationActions(p libsignal.GroupSecretParams, invite string, presentation []byte, decline bool) (*proto.GroupChange_Actions, error) {
	a := &proto.GroupChange_Actions{}
	switch {
	case decline:
		encrypted, err := encryptMember(p, invite)
		if err != nil {
			return nil, err
		}
		a.DeleteMembersPendingProfileKey = []*proto.GroupChange_Actions_DeleteMemberPendingProfileKeyAction{{DeletedUserId: encrypted}}
	case len(presentation) == 0:
		return nil, errors.New("missing group profile credential")
	case strings.HasPrefix(invite, "PNI:"):
		a.PromoteMembersPendingPniAciProfileKey = []*proto.GroupChange_Actions_PromoteMemberPendingPniAciProfileKeyAction{{Presentation: presentation}}
	default:
		a.PromoteMembersPendingProfileKey = []*proto.GroupChange_Actions_PromoteMemberPendingProfileKeyAction{{Presentation: presentation}}
	}
	return a, nil
}

func (s *Service) commitGroupChange(ctx context.Context, g *store.Group, p libsignal.GroupSecretParams, actions *proto.GroupChange_Actions, u GroupUpdate, ownInvite string) (GroupResult, error) {
	before := slices.Concat(g.MemberACIs, g.PendingMembers)
	before = slices.DeleteFunc(before, func(target string) bool { return target == ownInvite })
	actions.Version = uint32(g.Revision) + 1
	change, err := s.patchGroup(ctx, p, actions, "")
	if err != nil {
		return GroupResult{ID: g.GroupID}, err
	}
	if u.Quit {
		g.Revision = int(actions.Version)
		g.MemberACIs = nil
		g.PendingMembers = nil
		g.EndorsementsResponse = nil
		g.EndorsementsExpiry = time.Time{}
		if u.Delete {
			err = s.store.DeleteGroup(g.GroupID)
		} else {
			err = s.store.SaveGroup(g)
		}
	} else {
		err = s.FetchGroupDetails(ctx, g)
		if err == nil {
			err = s.store.SaveGroup(g)
		}
	}
	if err != nil {
		return GroupResult{ID: g.GroupID}, fmt.Errorf("group updated but refresh failed: %w", err)
	}
	return s.notifyGroup(ctx, g, before, change)
}

func (s *Service) patchGroup(ctx context.Context, p libsignal.GroupSecretParams, a *proto.GroupChange_Actions, suffix string) ([]byte, error) {
	var response proto.GroupChangeResponse
	if err := s.groupRequest(ctx, p, "PATCH", suffix, a, &response); err != nil {
		return nil, err
	}
	signed := response.GroupChange
	if len(signed.GetActions()) == 0 || len(signed.GetServerSignature()) == 0 {
		return nil, errors.New("missing signed group change")
	}
	return pb.Marshal(signed)
}

func (s *Service) JoinGroup(ctx context.Context, link string) (GroupResult, error) {
	key, password, err := parseGroupInvite(link)
	if err != nil {
		return GroupResult{}, err
	}
	g, p, err := groupParams(key)
	if err != nil {
		return GroupResult{}, err
	}
	encoded := base64.RawURLEncoding.EncodeToString(password)
	var info proto.GroupJoinInfo
	if err = s.groupRequest(ctx, p, "GET", "join/"+encoded, nil, &info); err != nil {
		return GroupResult{}, err
	}
	if info.PendingAdminApproval {
		return GroupResult{ID: g.GroupID}, nil
	}
	m, err := s.groupMember(ctx, p, s.localACI, proto.Member_DEFAULT)
	if err != nil {
		return GroupResult{}, err
	}
	a := &proto.GroupChange_Actions{Version: info.Version + 1}
	switch info.AddFromInviteLink {
	case proto.AccessControl_ADMINISTRATOR:
		a.AddMembersPendingAdminApproval = []*proto.GroupChange_Actions_AddMemberPendingAdminApprovalAction{{Added: &proto.MemberPendingAdminApproval{Presentation: m.Presentation}}}
	case proto.AccessControl_ANY:
		a.AddMembers = []*proto.GroupChange_Actions_AddMemberAction{{Added: m}}
	default:
		return GroupResult{}, errors.New("group link is disabled")
	}
	change, err := s.patchGroup(ctx, p, a, "?inviteLinkPassword="+encoded)
	if err != nil {
		return GroupResult{}, err
	}
	g.Revision = int(a.Version)
	if info.AddFromInviteLink == proto.AccessControl_ANY {
		if err = s.FetchGroupDetails(ctx, g); err != nil {
			return GroupResult{ID: g.GroupID}, fmt.Errorf("joined but refresh failed: %w", err)
		}
	}
	if err = s.store.SaveGroup(g); err != nil {
		return GroupResult{}, err
	}
	return s.notifyGroup(ctx, g, nil, change)
}

// Send a single transcript and deliver the signed change to both the old
// and new membership. Removed members still need the removal notification.
func (s *Service) notifyGroup(ctx context.Context, g *store.Group, before []string, change []byte) (GroupResult, error) {
	res := GroupResult{ID: g.GroupID, Timestamp: uint64(time.Now().UnixMilli())}
	dm := &proto.DataMessage{GroupV2: &proto.GroupContextV2{MasterKey: g.MasterKey, Revision: pb.Uint32(uint32(g.Revision)), GroupChange: change}}
	content := &proto.Content{DataMessage: dm}
	prepareData(dm, res.Timestamp, nil)
	raw, err := pb.Marshal(content)
	if err != nil {
		return res, err
	}
	var failures []error
	for _, target := range groupNotificationTargets(s.localACI, before, g.MemberACIs, g.PendingMembers) {
		if err = s.sender.sendWithSealedFallback(ctx, target, raw, res.Timestamp); err != nil {
			failures = append(failures, fmt.Errorf("group changed but notification failed: %w", err))
			continue
		}
		res.Recipients = append(res.Recipients, target)
	}
	if err = s.groupSender.sendGroupSyncMessage(ctx, content, res.Timestamp, res.Recipients); err != nil {
		failures = append(failures, fmt.Errorf("group changed but sync failed: %w", err))
	}
	return res, errors.Join(failures...)
}

func groupNotificationTargets(self string, groups ...[]string) []string {
	seen := map[string]bool{self: true, "": true}
	var targets []string
	for _, group := range groups {
		for _, id := range group {
			if !seen[id] {
				targets = append(targets, id)
				seen[id] = true
			}
		}
	}
	return targets
}
