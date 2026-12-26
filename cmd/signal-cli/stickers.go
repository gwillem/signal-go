package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/proto"
)

func stickerID(value string) (uint32, error) {
	n, err := strconv.ParseUint(value, 10, 32)
	if err != nil {
		return 0, errors.New("invalid sticker ID")
	}
	return uint32(n), nil
}

func attachSticker(ctx context.Context, c *client.Client, dm *proto.DataMessage, value string) error {
	pack, index, ok := strings.Cut(value, ":")
	if !ok {
		return errors.New("expected packId:stickerId")
	}
	id, err := stickerID(index)
	if err != nil {
		return err
	}
	data, sticker, err := c.GetSticker(ctx, pack, id)
	if err != nil {
		return err
	}
	sticker.Data, err = c.UploadAttachment(ctx, data, "", http.DetectContentType(data))
	if err != nil {
		return err
	}
	dm.Sticker = sticker
	return nil
}

func binaryResult(data []byte) result {
	b := base64.StdEncoding.EncodeToString(data)
	return result{object{"data": b}, b + "\n"}
}

func stickers(ctx context.Context, c *client.Client, cmd string, p options) (result, error) {
	switch cmd {
	case "uploadStickerPack":
		pack, err := stickerInput(p.get("recipient"))
		if err != nil {
			return result{}, err
		}
		url, err := c.UploadStickerPack(ctx, pack)
		if url == "" {
			return result{}, err
		}
		return result{object{"url": url}, url + "\n"}, err
	case "getSticker":
		id, err := stickerID(p.get("sticker-id"))
		if err != nil {
			return result{}, err
		}
		data, _, err := c.GetSticker(ctx, p.get("pack-id"), id)
		if err != nil {
			return result{}, err
		}
		return binaryResult(data), nil
	case "addStickerPack":
		if !p.has("uri") {
			return result{}, errors.New("sticker URI required")
		}
		for _, uri := range p["uri"] {
			if err := c.AddStickerPack(ctx, uri); err != nil {
				return result{}, err
			}
		}
		return empty(), nil
	default:
		packs, err := c.StickerPacks(ctx)
		if err != nil {
			return result{}, err
		}
		var text strings.Builder
		for _, pack := range packs {
			fmt.Fprintf(&text, "Pack %s: “%s” by “%s” has %d stickers. %s\n", pack.ID, pack.Title, pack.Author, len(pack.Stickers), pack.URL)
		}
		return result{packs, text.String()}, nil
	}
}
