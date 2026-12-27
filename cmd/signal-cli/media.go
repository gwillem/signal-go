package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"mime"
	"strconv"
	"strings"

	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/proto"
	pb "google.golang.org/protobuf/proto"
)

func imageSize(data []byte, dimension string) (uint32, uint32, error) {
	if dimension == "" {
		cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
		if err != nil {
			return 0, 0, nil
		}
		return uint32(cfg.Width), uint32(cfg.Height), nil
	}
	w, h, ok := strings.Cut(dimension, "x")
	width, e1 := strconv.ParseUint(w, 10, 31)
	height, e2 := strconv.ParseUint(h, 10, 31)
	if !ok || e1 != nil || e2 != nil || width == 0 || height == 0 || w[0] == '0' || h[0] == '0' {
		return 0, 0, errors.New("expected positive WIDTHxHEIGHT")
	}
	return uint32(width), uint32(height), nil
}

func validBlurHash(value string) bool {
	const digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz#$%*+,-.:;=?@[]^_{|}~"
	if len(value) < 6 {
		return false
	}
	flag := strings.IndexByte(digits, value[0])
	return flag >= 0 && flag <= 80 && len(value) == 4+2*(flag%9+1)*(flag/9+1) && strings.Trim(value, digits) == ""
}

func uploadPreview(ctx context.Context, c *client.Client, path string) (*proto.AttachmentPointer, error) {
	data, name, kind, err := attachmentInput(path)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(kind, "image/") {
		return nil, errors.New("preview must be an image")
	}
	file, err := c.UploadAttachment(ctx, data, name, kind)
	if err != nil {
		return nil, err
	}
	w, h, _ := imageSize(data, "")
	if w > 0 && h > 0 {
		file.Width = &w
		file.Height = &h
	}
	return file, nil
}

func attachPreviews(ctx context.Context, c *client.Client, dm *proto.DataMessage, p options) error {
	if p.has("preview-image") {
		if len(dm.Preview) != 1 {
			return errors.New("missing preview metadata")
		}
		file, err := uploadPreview(ctx, c, p.get("preview-image"))
		if err != nil {
			return err
		}
		dm.Preview[0].Image = file
	}
	for _, raw := range p["quote-attachment"] {
		if dm.Quote == nil {
			return errors.New("missing quote")
		}
		parts := strings.SplitN(raw, ":", 3)
		if _, _, err := mime.ParseMediaType(parts[0]); err != nil || !strings.Contains(parts[0], "/") {
			return fmt.Errorf("invalid quoted content type")
		}
		item := &proto.DataMessage_Quote_QuotedAttachment{ContentType: &parts[0]}
		if len(parts) > 1 && parts[1] != "" {
			item.FileName = &parts[1]
		}
		if len(parts) > 2 && parts[2] != "" {
			file, err := uploadPreview(ctx, c, parts[2])
			if err != nil {
				return err
			}
			item.Thumbnail = file
		}
		dm.Quote.Attachments = append(dm.Quote.Attachments, item)
	}
	if p.has("preview-image") || p.has("quote-attachment") {
		dm.RequiredProtocolVersion = pb.Uint32(max(dm.GetRequiredProtocolVersion(), uint32(proto.DataMessage_CDN_SELECTOR_ATTACHMENTS)))
	}
	return nil
}
