package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"testing"
)

func TestStickerZip(t *testing.T) {
	for _, name := range []string{"test.png", "../test.png", "/etc/passwd"} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		for n, b := range map[string]string{"manifest.json": `{"title":"Test","stickers":[{"file":"` + name + `","emoji":"a"}]}`, "test.png": "test"} {
			f, err := z.Create(n)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = f.Write([]byte(b)); err != nil {
				t.Fatal(err)
			}
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		uri := "data:application/zip;base64," + base64.StdEncoding.EncodeToString(buf.Bytes())
		pack, err := stickerInput(uri)
		if (name == "test.png") != (err == nil) {
			t.Fatal(name, err)
		}
		if err == nil && (len(pack.Stickers) != 1 || pack.Stickers[0].Emoji != "a") {
			t.Fatal("bad sticker entry")
		}
	}
	if _, err := rpcOptions("uploadStickerPack", object{"path": "manifest.json"}); err == nil {
		t.Fatal("accepted RPC path")
	}
}
