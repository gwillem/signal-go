package signalservice

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func (s *Service) downloadCDN(ctx context.Context, path string, limit int64) ([]byte, error) {
	if strings.ContainsAny(path, "?#\\") || strings.Contains(path, "..") {
		return nil, errors.New("invalid CDN path")
	}
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", signalcrypto.CDNBaseURL+"/"+strings.TrimLeft(path, "/"), nil)
	if err != nil {
		return nil, err
	}
	client := *s.transport.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CDN download: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(body)) > limit {
		return nil, errors.New("CDN file too large")
	}
	return body, err
}

func stickerLink(uri string) (store.StickerPack, error) {
	var p store.StickerPack
	_, fragment, ok := strings.Cut(uri, "#")
	values, err := url.ParseQuery(fragment)
	if !ok || err != nil {
		return p, errors.New("invalid sticker pack URI")
	}
	p.ID, err = hex.DecodeString(values.Get("pack_id"))
	if err != nil || len(p.ID) != 16 {
		return p, errors.New("invalid sticker pack ID")
	}
	p.Key, err = hex.DecodeString(values.Get("pack_key"))
	if err != nil || len(p.Key) != 32 {
		return p, errors.New("invalid sticker pack key")
	}
	p.Installed = true
	return p, nil
}

func (s *Service) stickerData(ctx context.Context, p store.StickerPack, path string) ([]byte, error) {
	if len(p.ID) != 16 || len(p.Key) != 32 {
		return nil, errors.New("invalid sticker pack credentials")
	}
	data, err := s.downloadCDN(ctx, fmt.Sprintf("stickers/%x/%s", p.ID, path), 1<<20)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, p.Key, nil, "Sticker Pack", 64)
	if err != nil {
		return nil, err
	}
	return signalcrypto.DecryptAttachment(data, key)
}

func (s *Service) manifest(ctx context.Context, p store.StickerPack) (*proto.Pack, error) {
	fetch := len(p.Manifest) == 0
	if fetch {
		data, err := s.stickerData(ctx, p, "manifest.proto")
		if err != nil {
			return nil, err
		}
		p.Manifest = data
	}
	var pack proto.Pack
	if err := pb.Unmarshal(p.Manifest, &pack); err != nil {
		return nil, err
	}
	if len(pack.Stickers) == 0 {
		return nil, errors.New("empty sticker pack")
	}
	if fetch {
		if err := s.store.SaveStickerPack(p); err != nil {
			return nil, err
		}
	}
	return &pack, nil
}

func (s *Service) AddStickerPack(ctx context.Context, uri string) error {
	p, err := stickerLink(uri)
	if err != nil {
		return err
	}
	if _, err = s.manifest(ctx, p); err != nil {
		return err
	}
	op := &proto.SyncMessage_StickerPackOperation{PackId: p.ID, PackKey: p.Key, Type: proto.SyncMessage_StickerPackOperation_INSTALL.Enum()}
	return s.sendSync(ctx, &proto.SyncMessage{StickerPackOperation: []*proto.SyncMessage_StickerPackOperation{op}})
}

type StickerPack struct {
	ID        string                `json:"packId"`
	URL       string                `json:"url"`
	Installed bool                  `json:"installed"`
	Title     string                `json:"title"`
	Author    string                `json:"author"`
	Cover     *proto.Pack_Sticker   `json:"cover"`
	Stickers  []*proto.Pack_Sticker `json:"stickers"`
}

func (s *Service) StickerPacks(ctx context.Context) ([]StickerPack, error) {
	rows, err := s.store.StickerPacks(nil)
	if err != nil {
		return nil, err
	}
	packs := make([]StickerPack, 0, len(rows))
	for _, row := range rows {
		pack, err := s.manifest(ctx, row)
		if err != nil {
			return nil, err
		}
		packs = append(packs, StickerPack{ID: hex.EncodeToString(row.ID), URL: fmt.Sprintf("https://signal.art/addstickers/#pack_id=%x&pack_key=%x", row.ID, row.Key), Installed: row.Installed, Title: pack.GetTitle(), Author: pack.GetAuthor(), Cover: pack.Cover, Stickers: pack.Stickers})
	}
	return packs, nil
}

func (s *Service) GetSticker(ctx context.Context, id string, index uint32) ([]byte, *proto.DataMessage_Sticker, error) {
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 {
		return nil, nil, errors.New("invalid sticker pack ID")
	}
	rows, err := s.store.StickerPacks(raw)
	if err != nil {
		return nil, nil, err
	}
	if len(rows) == 0 {
		return nil, nil, errors.New("unknown sticker pack")
	}
	p := rows[0]
	pack, err := s.manifest(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	for _, sticker := range append(pack.Stickers, pack.Cover) {
		if sticker == nil || sticker.GetId() != index {
			continue
		}
		data, err := s.stickerData(ctx, p, fmt.Sprintf("full/%d", index))
		if err != nil {
			return nil, nil, err
		}
		return data, &proto.DataMessage_Sticker{PackId: p.ID, PackKey: p.Key, StickerId: &index, Emoji: sticker.Emoji}, nil
	}
	return nil, nil, errors.New("unknown sticker ID")
}
