package signal

import (
	"context"
	"errors"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalservice"
)

type StickerPack = signalservice.StickerPack

func (c *Client) AddStickerPack(ctx context.Context, uri string) error {
	if c.service == nil {
		return errors.New("client: not loaded")
	}
	return c.service.AddStickerPack(ctx, uri)
}

func (c *Client) StickerPacks(ctx context.Context) ([]StickerPack, error) {
	if c.service == nil {
		return nil, errors.New("client: not loaded")
	}
	return c.service.StickerPacks(ctx)
}

func (c *Client) GetSticker(ctx context.Context, id string, index uint32) ([]byte, *proto.DataMessage_Sticker, error) {
	if c.service == nil {
		return nil, nil, errors.New("client: not loaded")
	}
	return c.service.GetSticker(ctx, id, index)
}

type StickerImage = signalservice.StickerImage
type StickerUpload = signalservice.StickerUpload

// UploadStickerPack returns a share link containing the pack decryption key.
func (c *Client) UploadStickerPack(ctx context.Context, u StickerUpload) (string, error) {
	if c.service == nil {
		return "", errors.New("client: not loaded")
	}
	return c.service.UploadStickerPack(ctx, u, func(count int) (*libsignal.StickerUploadForms, error) {
		if err := c.ensureCDSI(); err != nil {
			return nil, err
		}
		return libsignal.GetStickerUploadForms(ctx, c.asyncCtx, c.connMgr, c.aci, c.deviceID, c.password, count)
	})
}
