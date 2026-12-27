package signalservice

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gwillem/signal-go/internal/signalcrypto"
)

func TestProfilePatchPreservesOmittedFields(t *testing.T) {
	key := make([]byte, 32)
	cipher, err := signalcrypto.NewProfileCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	about, err := cipher.EncryptString("preserved", 128)
	if err != nil {
		t.Fatal(err)
	}
	sharing, err := cipher.EncryptBoolean(true)
	if err != nil {
		t.Fatal(err)
	}
	updated := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			json.NewEncoder(w).Encode(map[string]any{"about": about, "phoneNumberSharing": sharing, "avatar": "avatar/old", "badges": []any{map[string]any{"id": "existing", "visible": true}}})
			return
		}
		var body profileWrite
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		name, err := cipher.DecryptString(body.Name)
		if err != nil || name != "updated" || !bytes.Equal(body.About, about) || !bytes.Equal(body.PhoneNumberSharing, sharing) || !body.SameAvatar || !body.Avatar || len(body.BadgeIDs) != 1 || body.BadgeIDs[0] != "existing" {
			t.Error("profile patch lost existing fields")
		}
		updated = true
	}))
	s := Service{transport: NewTransport(srv.URL, nil, nil)}
	name := "updated"
	err = s.SetProfile(t.Context(), "00000000-0000-4000-8000-000000000001", key, &ProfileOptions{Name: &name})
	srv.Close()
	if err != nil || !updated {
		t.Fatal(err)
	}
}

type avatarTransport func(*http.Request) (*http.Response, error)

func (f avatarTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestAvatarUpload(t *testing.T) {
	data := []byte("\x89PNG\r\n\x1a\nexample")
	cipher, err := signalcrypto.NewProfileCipher(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := Service{transport: NewTransport("", nil, nil)}
	s.transport.client.Transport = avatarTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Host != "cdn.signal.org" || req.Header.Get("Authorization") != "" || req.FormValue("key") != "avatar" || req.FormValue("Content-Type") != "image/png" {
			t.Fatal("bad CDN form")
		}
		f, _, err := req.FormFile("file")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		encrypted, err := io.ReadAll(f)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := cipher.Decrypt(encrypted)
		if err != nil || !bytes.Equal(plain, data) {
			t.Fatal("avatar mismatch", err)
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	})
	if err = s.uploadAvatar(t.Context(), data, []byte(`{"key":"avatar","credential":"c","acl":"a","algorithm":"h","date":"d","policy":"p","signature":"s"}`), cipher); err != nil {
		t.Fatal(err)
	}
}
