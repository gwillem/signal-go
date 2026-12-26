package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	client "github.com/gwillem/signal-go"
)

func (p options) optional(key string) *string {
	if !p.has(key) {
		return nil
	}
	v := p.get(key)
	return &v
}

func manageGroup(ctx context.Context, c *client.Client, cmd string, p options) (result, error) {
	var res client.GroupResult
	var err error
	if cmd == "joinGroup" {
		res, err = c.JoinGroup(ctx, p.get("uri"))
	} else {
		var id string
		if p.has("group-id") || cmd != "updateGroup" {
			id, err = groupHex(p.get("group-id"))
			if err != nil {
				return result{}, err
			}
		}
		u := client.GroupUpdate{Name: p.optional("name"), Description: p.optional("description"), Label: p.optional("member-label"), LabelEmoji: p.optional("member-label-emoji"), Quit: cmd == "quitGroup", Terminate: cmd == "terminateGroup", Delete: p.yes("delete"), ResetLink: p.yes("reset-link"), Link: p.get("link"), AddPermission: p.get("set-permission-add-member"), EditPermission: p.get("set-permission-edit-details"), SendPermission: p.get("set-permission-send-messages")}
		if p.has("expiration") {
			v, err := p.integer("expiration", 0)
			if err != nil || v < 0 || v > math.MaxUint32 {
				return result{}, errors.New("invalid expiration")
			}
			seconds := uint32(v)
			u.Expiration = &seconds
		}
		if p.has("avatar") {
			u.Avatar = []byte{}
			if p.get("avatar") != "" {
				u.Avatar, _, _, err = attachmentInput(p.get("avatar"))
				if err != nil {
					return result{}, err
				}
			}
		}
		for _, field := range []struct {
			key string
			ids *[]string
		}{{"member", &u.Members}, {"remove-member", &u.Remove}, {"admin", &u.Admins}, {"remove-admin", &u.Demote}, {"ban", &u.Ban}, {"unban", &u.Unban}} {
			for _, target := range p[field.key] {
				aci, err := c.ResolveRecipient(ctx, target)
				if err != nil {
					return result{}, err
				}
				if !slices.Contains(*field.ids, aci) {
					*field.ids = append(*field.ids, aci)
				}
			}
		}
		res, err = c.UpdateGroup(ctx, id, u)
	}
	if err != nil {
		return result{}, err
	}
	obj := object{}
	text := ""
	if !p.has("group-id") {
		obj["groupId"] = groupBase64(res.ID)
		text = fmt.Sprintf("Created new group: %q\n", obj["groupId"])
		if cmd == "joinGroup" {
			text = fmt.Sprintf("Joined group: %q\n", obj["groupId"])
		}
	}
	if res.Timestamp > 0 {
		rows := []object{}
		for _, id := range res.Recipients {
			rows = append(rows, object{"type": "SUCCESS", "recipientAddress": address(c.LookupNumber(id), id)})
		}
		obj["timestamp"], obj["results"] = res.Timestamp, rows
		text += fmt.Sprintln(res.Timestamp)
	}
	return result{obj, text}, nil
}

func describeGroup(c *client.Client, g *client.Group, row object) {
	members, admins := []object{}, []object{}
	for _, id := range g.MemberACIs {
		number := nullable(c.LookupNumber(id))
		admin := slices.Contains(g.AdminACIs, id)
		m := object{"number": number, "uuid": id, "isAdmin": admin}
		if label := g.Labels[id]; label[0] != "" || label[1] != "" {
			if label[0] != "" {
				m["labelEmoji"] = label[0]
			}
			if label[1] != "" {
				m["label"] = label[1]
			}
		}
		members = append(members, m)
		if admin {
			admins = append(admins, object{"number": number, "uuid": id})
		}
	}
	row["members"], row["admins"], row["isMember"] = members, admins, slices.Contains(g.MemberACIs, c.ACI())
	row["name"], row["description"], row["messageExpirationTime"] = g.Name, g.Description, g.Expiration
	row["permissionAddMember"], row["permissionEditDetails"], row["permissionSendMessage"] = g.PermissionAddMember, g.PermissionEditDetails, g.PermissionSendMessage
	row["isTerminated"], row["groupInviteLink"] = g.Terminated, nullable(g.InviteLink)
	for k, ids := range map[string][]string{"pendingMembers": g.PendingMembers, "requestingMembers": g.RequestingMembers, "banned": g.BannedMembers} {
		items := []object{}
		for _, id := range ids {
			items = append(items, object{"number": nullable(c.LookupNumber(id)), "uuid": id})
		}
		row[k] = items
	}
}

func groupDescription(c *client.Client, g *client.Group, gid string, row object) string {
	list := func(ids []string) string {
		members := make([]string, 0, len(ids))
		for _, id := range ids {
			members = append(members, identifier(c.LookupNumber(id), id))
		}
		return "[" + strings.Join(members, ", ") + "]"
	}
	expiry := "disabled"
	if g.Expiration != 0 {
		expiry = fmt.Sprintf("%ds", g.Expiration)
	}
	link := g.InviteLink
	if link == "" {
		link = "-"
	}
	return fmt.Sprintf("Id: %s Name: %s Description: %s Active: %t Blocked: %t Terminated: %t Members: %s Pending members: %s Requesting members: %s Banned: %s Message expiration: %s Link: %s", gid, g.Name, g.Description, row["isMember"], row["isBlocked"], g.Terminated, list(g.MemberACIs), list(g.PendingMembers), list(g.RequestingMembers), list(g.BannedMembers), expiry, link)
}
