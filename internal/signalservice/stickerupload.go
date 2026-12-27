package signalservice

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

type StickerImage struct {
	Data               []byte
	Emoji, ContentType string
}
type StickerUpload struct {
	Title, Author string
	Cover         *StickerImage
	Stickers      []StickerImage
}

func (u StickerUpload) manifest() ([]byte, [][]byte, error) {
	if len(u.Stickers) == 0 || len(u.Stickers) > 200 {
		return nil, nil, errors.New("expected 1 to 200 stickers")
	}
	var files [][]byte
	entry := func(img StickerImage) (*proto.Pack_Sticker, error) {
		if len(img.Data) == 0 || len(img.Data) > 300<<10 {
			return nil, errors.New("sticker must be at most 300 KiB and nonempty")
		}
		kind := http.DetectContentType(img.Data)
		if kind != "image/webp" && kind != "image/png" {
			return nil, errors.New("expected PNG, APNG or WebP sticker")
		}
		if img.ContentType != "" && img.ContentType != kind {
			if kind != "image/png" || img.ContentType != "image/apng" {
				return nil, errors.New("sticker content type mismatch")
			}
			kind = img.ContentType
		}
		id := uint32(len(files))
		files = append(files, img.Data)
		return &proto.Pack_Sticker{Id: &id, Emoji: &img.Emoji, ContentType: &kind}, nil
	}
	pack := &proto.Pack{Title: &u.Title, Author: &u.Author}
	for _, img := range u.Stickers {
		sticker, err := entry(img)
		if err != nil {
			return nil, nil, err
		}
		pack.Stickers = append(pack.Stickers, sticker)
	}
	pack.Cover = pack.Stickers[0]
	if u.Cover != nil {
		cover, err := entry(*u.Cover)
		if err != nil {
			return nil, nil, err
		}
		pack.Cover = cover
	}
	manifest, err := pb.Marshal(pack)
	if len(manifest) > 1<<20 {
		return nil, nil, errors.New("sticker manifest too large")
	}
	return manifest, files, err
}

func (s *Service) UploadStickerPack(ctx context.Context, u StickerUpload, getForms func(int) (*libsignal.StickerUploadForms, error)) (string, error) {
	manifest, files, err := u.manifest()
	if err != nil {
		return "", err
	}
	forms, err := getForms(len(files))
	if err != nil {
		return "", err
	}
	if forms == nil || len(forms.Stickers) != len(files) {
		return "", errors.New("missing sticker upload forms")
	}
	id, err := hex.DecodeString(forms.PackID)
	if err != nil || len(id) != 16 {
		return "", errors.New("invalid sticker pack ID")
	}
	key := make([]byte, 32)
	rand.Read(key)
	upload := func(data []byte, form cdnForm) error {
		wire, err := signalcrypto.EncryptSticker(data, key)
		if err != nil {
			return err
		}
		return s.uploadCDN0(ctx, form, "application/octet-stream", wire)
	}
	for i, file := range files {
		if err = upload(file, forms.Stickers[i]); err != nil {
			return "", fmt.Errorf("sticker %d: %w", i, err)
		}
	}
	if err = upload(manifest, forms.Manifest); err != nil {
		return "", err
	}
	link := fmt.Sprintf("https://signal.art/addstickers/#pack_id=%x&pack_key=%x", id, key)
	if err = s.store.SaveStickerPack(store.StickerPack{ID: id, Key: key, Manifest: manifest, Installed: true}); err != nil {
		return link, err
	}
	if err = s.sendSync(ctx, &proto.SyncMessage{StickerPackOperation: []*proto.SyncMessage_StickerPackOperation{{PackId: id, PackKey: key, Type: proto.SyncMessage_StickerPackOperation_INSTALL.Enum()}}}); err != nil {
		logf(s.logger, "sticker pack uploaded but sync failed: %v", err)
	}
	return link, nil
}
