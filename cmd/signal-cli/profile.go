package main

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"

	client "github.com/gwillem/signal-go"
)

func getAvatar(ctx context.Context, c *client.Client, p options) (result, error) {
	var kind, id string
	for _, key := range []string{"contact", "profile", "group-id"} {
		if p.has(key) {
			if kind != "" {
				return result{}, errors.New("specify one avatar source")
			}
			kind, id = key, p.get(key)
		}
	}
	if id == "" {
		return result{}, errors.New("specify --contact, --profile or --group-id")
	}
	if kind == "group-id" {
		hex, err := groupHex(id)
		if err != nil {
			return result{}, err
		}
		id = hex
	}
	data, err := c.Avatar(ctx, kind, id)
	if err != nil {
		return result{}, err
	}
	return binaryResult(data), nil
}

func updateProfile(ctx context.Context, c *client.Client, p options) error {
	opts := client.ProfileUpdate{RemoveAvatar: p.yes("remove-avatar")}
	if p.has("mobile-coin-address") {
		value := strings.TrimRight(p.get("mobile-coin-address"), "=")
		address, err := base64.RawStdEncoding.DecodeString(value)
		if err != nil || len(address) == 0 {
			return errors.New("expected a base64 MobileCoin public address")
		}
		opts.MobileCoinAddress = address
	}
	if p.has("avatar") {
		if opts.RemoveAvatar {
			return errors.New("cannot set and remove avatar together")
		}
		data, _, _, err := attachmentInput(p.get("avatar"))
		if err != nil {
			return err
		}
		opts.Avatar = data
	}
	if p.has("given-name") || p.has("name") || p.has("family-name") {
		name := p.get("given-name")
		if !p.has("given-name") {
			name = p.get("name")
		}
		family := p.get("family-name")
		if strings.ContainsRune(name+family, 0) {
			return errors.New("invalid name")
		}
		if !p.has("name") && !p.has("given-name") {
			profile, err := c.GetServerProfile(ctx)
			if err != nil {
				return err
			}
			name, _, _ = strings.Cut(profile.Name, "\x00")
		}
		if family != "" {
			name += "\x00" + family
		}
		opts.Name = &name
	}
	if p.has("about") {
		v := p.get("about")
		opts.About = &v
	}
	if p.has("about-emoji") {
		v := p.get("about-emoji")
		opts.AboutEmoji = &v
	}
	return c.UpdateProfile(ctx, opts)
}
