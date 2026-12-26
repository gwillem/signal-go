package signal

import (
	"context"
	"errors"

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
