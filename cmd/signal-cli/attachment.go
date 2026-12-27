package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalservice"
	pb "google.golang.org/protobuf/proto"
)

func attachmentInput(value string) ([]byte, string, string, error) {
	var r io.Reader
	var name, kind string
	if strings.HasPrefix(value, "data:") {
		meta, b, ok := strings.Cut(value[5:], ",")
		if !ok || !strings.HasSuffix(meta, ";base64") {
			return nil, "", "", fmt.Errorf("expected a base64 data URI")
		}
		var params map[string]string
		var err error
		kind, params, err = mime.ParseMediaType(strings.TrimSuffix(meta, ";base64"))
		if err != nil {
			return nil, "", "", err
		}
		name = params["filename"]
		r = base64.NewDecoder(base64.StdEncoding, strings.NewReader(b))
	} else {
		f, err := os.Open(value)
		if err != nil {
			return nil, "", "", err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return nil, "", "", fmt.Errorf("attachment must be a regular file")
		}
		name = filepath.Base(value)
		kind = mime.TypeByExtension(filepath.Ext(name))
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, signalservice.MaxAttachmentSize+1))
	if err != nil {
		return nil, "", "", err
	}
	if len(b) > signalservice.MaxAttachmentSize {
		return nil, "", "", fmt.Errorf("attachment exceeds 100 MiB")
	}
	if kind == "" {
		kind = http.DetectContentType(b)
	}
	return b, name, kind, nil
}

func attach(ctx context.Context, c *client.Client, msg *proto.Content, p options) error {
	if p.yes("view-once") && len(p["attachment"]) != 1 {
		return fmt.Errorf("view-once requires one attachment")
	}
	dm := msg.DataMessage
	if msg.EditMessage != nil {
		dm = msg.EditMessage.DataMessage
	}
	if p.has("sticker") {
		if err := attachSticker(ctx, c, dm, p.get("sticker")); err != nil {
			return err
		}
	}
	if p.has("preview-image") || p.has("quote-attachment") {
		if err := attachPreviews(ctx, c, dm, p); err != nil {
			return err
		}
	}
	dims, hashes := p["attachment-dimensions"], p["attachment-blurhash"]
	count := len(p["attachment"])
	if len(dims) > count || len(hashes) > count {
		return fmt.Errorf("more metadata values than attachments")
	}
	if p.yes("voice-note") && count == 0 {
		return fmt.Errorf("voice note requires an audio attachment")
	}
	for i, value := range p["attachment"] {
		data, name, kind, err := attachmentInput(value)
		if err != nil {
			return err
		}
		if p.yes("view-once") && !strings.HasPrefix(kind, "image/") && !strings.HasPrefix(kind, "video/") {
			return fmt.Errorf("view-once requires an image or video")
		}
		var dim, hash string
		if i < len(dims) {
			dim = dims[i]
		}
		if i < len(hashes) {
			hash = hashes[i]
		}
		w, h, err := imageSize(data, dim)
		if err != nil {
			return err
		}
		if hash != "" && !validBlurHash(hash) {
			return fmt.Errorf("invalid attachment BlurHash")
		}
		if p.yes("voice-note") && !strings.HasPrefix(kind, "audio/") {
			return fmt.Errorf("voice note requires audio")
		}
		file, err := c.UploadAttachment(ctx, data, name, kind)
		if err != nil {
			return err
		}
		if w > 0 && h > 0 {
			file.Width = &w
			file.Height = &h
		}
		if hash != "" {
			file.BlurHash = &hash
		}
		if p.yes("voice-note") {
			file.Flags = pb.Uint32(file.GetFlags() | uint32(proto.AttachmentPointer_VOICE_MESSAGE))
		}
		dm.Attachments = append(dm.Attachments, file)
		dm.RequiredProtocolVersion = pb.Uint32(max(dm.GetRequiredProtocolVersion(), uint32(proto.DataMessage_CDN_SELECTOR_ATTACHMENTS)))
		if p.yes("view-once") {
			dm.IsViewOnce = pb.Bool(true)
		}
	}
	return nil
}

// An attachment name from another device must never be treated as a path.
func attachmentID(ptr *proto.AttachmentPointer) string {
	if ptr.GetCdnKey() != "" {
		return ptr.GetCdnKey()
	}
	return fmt.Sprint(ptr.GetCdnId())
}

func (acc *account) attachmentDir() string {
	return filepath.Join(acc.dir, "attachments", fmt.Sprintf("%x", sha256.Sum256([]byte(acc.ACI()))))
}
func (acc *account) attachmentPath(id string) string {
	return filepath.Join(acc.attachmentDir(), fmt.Sprintf("%x", sha256.Sum256([]byte(acc.ACI()+"\x00"+id))))
}

func (acc *account) saveAttachment(ctx context.Context, ptr *proto.AttachmentPointer) error {
	path := acc.attachmentPath(attachmentID(ptr))
	b, err := acc.DownloadAttachment(ctx, ptr)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".incoming-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
func (acc *account) getAttachment(p options) (result, error) {
	if p.has("recipient") == p.has("group-id") {
		return result{}, fmt.Errorf("specify either --recipient or --group-id")
	}
	if p.has("group-id") {
		if _, err := groupHex(p.get("group-id")); err != nil {
			return result{}, err
		}
	}
	if p.get("id") == "" {
		return result{}, fmt.Errorf("attachment id required")
	}
	data, err := os.ReadFile(acc.attachmentPath(p.get("id")))
	if err != nil {
		return result{}, err
	}
	return binaryResult(data), nil
}

func sendStory(ctx context.Context, c *client.Client, p options) (result, error) {
	if !p.has("attachment") {
		return result{}, fmt.Errorf("story attachment required")
	}
	var group string
	var err error
	if p.has("group-id") {
		group, err = groupHex(p.get("group-id"))
		if err != nil {
			return result{}, err
		}
		g, err := c.RefreshGroup(ctx, group)
		if err != nil {
			return result{}, err
		}
		if g.Terminated || !slices.Contains(g.MemberACIs, c.ACI()) {
			return result{}, fmt.Errorf("story requires membership in an active group")
		}
	}
	data, name, kind, err := attachmentInput(p.get("attachment"))
	if err != nil {
		return result{}, err
	}
	if !strings.HasPrefix(kind, "image/") && !strings.HasPrefix(kind, "video/") {
		return result{}, fmt.Errorf("stories require an image or video")
	}
	file, err := c.UploadAttachment(ctx, data, name, kind)
	if err != nil {
		return result{}, err
	}
	ts := uint64(time.Now().UnixMilli())
	recipients, err := c.SendStory(ctx, group, file, !p.yes("no-replies"), ts)
	if err != nil && len(recipients) == 0 {
		return result{}, err
	}
	rows := []object{}
	if group != "" {
		rows = append(rows, object{"type": "SUCCESS", "groupId": p.get("group-id")})
	}
	for _, id := range recipients {
		rows = append(rows, object{"type": "SUCCESS", "recipientAddress": address(c.LookupNumber(id), id)})
	}
	return result{object{"timestamp": ts, "results": rows}, fmt.Sprintln(ts)}, err
}
