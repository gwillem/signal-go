package libsignal

import (
	"bytes"
	"testing"
)

func TestGroupWrite(t *testing.T) {
	p, err := DeriveGroupSecretParams(GroupMasterKey{42})
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("group name")
	blob, err := p.EncryptBlob(plain)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.DecryptBlob(blob); err != nil || !bytes.Equal(plain, got) {
		t.Fatal(got, err)
	}
	id := [17]byte{0, 7}
	encrypted, err := p.EncryptServiceID(id)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := p.DecryptServiceID([65]byte(encrypted)); err != nil || id != got {
		t.Fatal(got, err)
	}
	called := false
	_, err = p.GroupPresentation(SignalServerPublicParams, [16]byte{7}, make([]byte, 32), func(req []byte) ([]byte, error) { called = len(req) == 329; return []byte{1}, nil })
	if err == nil || !called {
		t.Fatal("expected malformed response error", err)
	}
}
