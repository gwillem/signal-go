package signalservice

import (
	"strings"
	"testing"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

func TestStickerManifestAndSync(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/stickers.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	s := Service{store: st}
	uri := "https://signal.art/addstickers/#pack_id=" + strings.Repeat("12", 16) + "&pack_key=" + strings.Repeat("34", 32)
	pack, err := stickerLink(uri)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stickerLink(uri + "0"); err == nil {
		t.Fatal("accepted invalid key")
	}
	pack.Manifest, err = pb.Marshal(&proto.Pack{Title: pb.String("sample"), Stickers: []*proto.Pack_Sticker{{Id: pb.Uint32(0)}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SaveStickerPack(pack); err != nil {
		t.Fatal(err)
	}
	pack.Manifest = nil
	pack.Installed = false
	if err = st.SaveStickerPack(pack); err != nil {
		t.Fatal(err)
	}
	list, err := s.StickerPacks(t.Context())
	if err != nil || len(list) != 1 || list[0].Installed || list[0].URL != uri || list[0].Title != "sample" {
		t.Fatal("incorrect pack", err)
	}
	if _, _, err = s.GetSticker(t.Context(), list[0].ID, 1); err == nil {
		t.Fatal("unknown sticker accepted")
	}
}
