package signalcrypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// NormalizePIN follows Signal-Android PinHashUtil.normalizeToString.
// Translate decimal digits only when the entire trimmed PIN is numeric.
func NormalizePIN(pin string) []byte {
	pin = strings.TrimSpace(pin)
	if strings.IndexFunc(pin, func(r rune) bool { return !unicode.IsDigit(r) }) == -1 {
		pin = strings.Map(func(r rune) rune {
			start := r
			for unicode.IsDigit(start - 1) {
				start--
			}
			return '0' + (r-start)%10
		}, pin)
	}
	return norm.NFKD.Bytes([]byte(pin))
}

// WrapSVRKey implements the fixed-length HmacSIV.encrypt format used by
// Signal-Android for the 32-byte master key in backup and expose requests.
func WrapSVRKey(encryption, master [32]byte) []byte {
	auth := pinMAC(encryption[:], []byte("auth"))
	defer clear(auth)
	enc := pinMAC(encryption[:], []byte("enc"))
	defer clear(enc)
	out := make([]byte, 48)
	copy(out[:16], pinMAC(auth, master[:]))
	mask := pinMAC(enc, out[:16])
	defer clear(mask)
	subtle.XORBytes(out[16:], mask, master[:])
	return out
}

func pinMAC(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// UnwrapSVRKey authenticates the recovery record before exposing a master key.
func UnwrapSVRKey(encryption [32]byte, wrapped []byte) ([32]byte, error) {
	var master [32]byte
	invalid := errors.New("invalid SVR2 recovery record")
	if len(wrapped) != 48 {
		return master, invalid
	}
	enc := pinMAC(encryption[:], []byte("enc"))
	defer clear(enc)
	mask := pinMAC(enc, wrapped[:16])
	defer clear(mask)
	subtle.XORBytes(master[:], mask, wrapped[16:])
	auth := pinMAC(encryption[:], []byte("auth"))
	defer clear(auth)
	if !hmac.Equal(wrapped[:16], pinMAC(auth, master[:])[:16]) {
		clear(master[:])
		return master, invalid
	}
	return master, nil
}
