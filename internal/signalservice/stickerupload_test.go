package signalservice

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func TestStickerPackUpload(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/account.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	aci := uuid.NewString()
	if err = st.SaveAccount(&store.Account{ACI: aci, DeviceID: 1}); err != nil {
		t.Fatal(err)
	}
	s := NewService(ServiceConfig{Store: st, LocalACI: aci, LocalDeviceID: 1})
	uploads := map[string][]byte{}
	s.transport.client.Transport = avatarTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "cdn.signal.org" || req.Header.Get("Authorization") != "" {
			t.Fatal("unexpected request")
		}
		f, _, err := req.FormFile("file")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		data, err := io.ReadAll(f)
		if err != nil {
			t.Fatal(err)
		}
		uploads[req.FormValue("key")] = data
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})
	form := func(k string) cdnForm {
		return cdnForm{Key: k, ACL: "a", Policy: "p", Algorithm: "a", Credential: "c", Date: "d", Signature: "s"}
	}
	img := StickerImage{Data: []byte("\x89PNG\r\n\x1a\nexample"), Emoji: "a"}
	url, err := s.UploadStickerPack(t.Context(), StickerUpload{Title: "Test", Stickers: []StickerImage{img}}, func(count int) (*libsignal.StickerUploadForms, error) {
		if count != 1 {
			t.Fatal(count)
		}
		return &libsignal.StickerUploadForms{PackID: strings.Repeat("12", 16), Manifest: form("manifest"), Stickers: []cdnForm{form("file")}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	creds, err := stickerLink(url)
	if err != nil {
		t.Fatal(err)
	}
	key, err := signalcrypto.StickerKey(creds.Key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := signalcrypto.DecryptAttachment(uploads["file"], key)
	if err != nil || !bytes.Equal(plain, img.Data) {
		t.Fatal("image round trip", err)
	}
	raw, err := signalcrypto.DecryptAttachment(uploads["manifest"], key)
	var pack proto.Pack
	if err != nil || pb.Unmarshal(raw, &pack) != nil || pack.Cover.GetEmoji() != "a" || len(pack.Stickers) != 1 {
		t.Fatal("manifest round trip", err)
	}
}
