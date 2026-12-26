package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	client "github.com/gwillem/signal-go"
)

// Open manifests relative to a confined directory or directly inside a zip.
// Never extract files, and never resolve RPC uploads against the host.
func stickerInput(path string) (client.StickerUpload, error) {
	var empty client.StickerUpload
	if filepath.Base(path) == "manifest.json" && !strings.HasPrefix(path, "data:") {
		root, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			return empty, err
		}
		defer root.Close()
		return readStickerManifest(root.FS())
	}
	if !strings.HasPrefix(path, "data:") && !strings.EqualFold(filepath.Ext(path), ".zip") {
		return empty, errors.New("expected manifest.json or a zip file")
	}
	data, _, _, err := attachmentInput(path)
	if err != nil {
		return empty, err
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return empty, err
	}
	return readStickerManifest(archive)
}

func readStickerManifest(files fs.FS) (client.StickerUpload, error) {
	var pack client.StickerUpload
	read := func(name string, max int64) ([]byte, error) {
		if !fs.ValidPath(name) || strings.Contains(name, "\\") || name == "." {
			return nil, errors.New("invalid sticker path")
		}
		info, err := fs.Stat(files, name)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > max {
			return nil, fmt.Errorf("invalid file or size for %q", name)
		}
		file, err := files.Open(name)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, max+1))
		if err != nil {
			return nil, err
		}
		if int64(len(raw)) > max {
			return nil, errors.New("sticker pack entry too large")
		}
		return raw, nil
	}
	type entry struct{ File, ContentType, Emoji string }
	var manifest struct {
		Title, Author string
		Cover         *entry
		Stickers      []entry
	}
	raw, err := read("manifest.json", 1<<20)
	if err != nil {
		return pack, err
	}
	if err = json.Unmarshal(raw, &manifest); err != nil {
		return pack, err
	}
	if len(manifest.Stickers) == 0 || len(manifest.Stickers) > 200 {
		return pack, errors.New("expected 1 to 200 stickers")
	}
	image := func(e entry) (client.StickerImage, error) {
		data, err := read(e.File, 300<<10)
		return client.StickerImage{Data: data, ContentType: e.ContentType, Emoji: e.Emoji}, err
	}
	pack.Title, pack.Author = manifest.Title, manifest.Author
	for _, e := range manifest.Stickers {
		img, err := image(e)
		if err != nil {
			return pack, err
		}
		pack.Stickers = append(pack.Stickers, img)
	}
	if e := manifest.Cover; e != nil {
		img, err := image(*e)
		if err != nil {
			return pack, err
		}
		pack.Cover = &img
	}
	return pack, nil
}
