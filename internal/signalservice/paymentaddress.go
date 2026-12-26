package signalservice

import (
	"encoding/binary"
	"errors"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	pb "google.golang.org/protobuf/proto"
)

// Android's ProfileCipher uses a four-byte little-endian length and a
// 776-character base64 field including the nonce and authentication tag.
func encryptPaymentAddress(cipher *signalcrypto.ProfileCipher, key *libsignal.PrivateKey, address []byte) ([]byte, error) {
	const padded = 776*6/8 - 12 - 16
	if len(address) == 0 || len(address) > padded {
		return nil, errors.New("invalid payment address length")
	}
	signature, err := key.Sign(address)
	if err != nil {
		return nil, err
	}
	data, err := pb.Marshal(&proto.PaymentAddress{Address: &proto.PaymentAddress_MobileCoin_{MobileCoin: &proto.PaymentAddress_MobileCoin{PublicAddress: address, Signature: signature}}})
	if err != nil {
		return nil, err
	}
	if len(data)+4 > padded {
		return nil, errors.New("payment address too large")
	}
	prefix := binary.LittleEndian.AppendUint32(nil, uint32(len(data)))
	return cipher.Encrypt(append(prefix, data...), padded)
}
