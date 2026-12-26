package signalservice

import (
	"encoding/binary"
	"testing"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	pb "google.golang.org/protobuf/proto"
)

func TestPaymentProfileField(t *testing.T) {
	key, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	defer pub.Destroy()
	cipher, err := signalcrypto.NewProfileCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	data, err := encryptPaymentAddress(cipher, key, []byte("address"))
	if err != nil || len(data) != 582 {
		t.Fatal(len(data), err)
	}
	raw, err := cipher.Decrypt(data)
	if err != nil {
		t.Fatal(err)
	}
	var p proto.PaymentAddress
	if err := pb.Unmarshal(raw[4:4+binary.LittleEndian.Uint32(raw)], &p); err != nil {
		t.Fatal(err)
	}
	m := p.GetMobileCoin()
	if ok, err := pub.Verify([]byte("address"), m.Signature); err != nil || !ok || string(m.PublicAddress) != "address" {
		t.Fatal(err)
	}
	if _, err := encryptPaymentAddress(cipher, key, make([]byte, 550)); err == nil {
		t.Fatal("oversize address accepted")
	}
}
