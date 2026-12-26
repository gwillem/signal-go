package signalservice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAttachmentUploadAndDownload(t *testing.T) {
	for _, cdn := range []int{2, 3} {
		t.Run(fmt.Sprint(cdn), func(t *testing.T) {
			var server *httptest.Server
			var wire []byte
			server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v4/attachments/form/upload" {
					if r.URL.Query().Get("uploadLength") != "592" {
						t.Errorf("unexpected padded length %s", r.URL)
					}
					json.NewEncoder(w).Encode(uploadForm{CDN: uint32(cdn), Location: server.URL + "/upload", Key: "abc", Headers: map[string]string{"X-Signed": "yes"}})
					return
				}
				if r.Header.Get("Authorization") != "" {
					t.Error("chat credentials sent to CDN")
				}
				if r.Method == "POST" && r.Header.Get("X-Signed") != "yes" {
					t.Error("missing form header")
				}
				if cdn == 2 && r.Method == "POST" {
					w.Header().Set("Location", server.URL+"/content")
					return
				}
				if cdn == 2 && r.Header.Get("Content-Range") != "bytes 0-591/592" {
					t.Error("incorrect range")
				}
				wire, _ = io.ReadAll(r.Body)
				if cdn == 3 {
					if r.Header.Get("Tus-Resumable") != "1.0.0" || r.Header.Get("Upload-Length") != "592" {
						t.Error("invalid TUS headers")
					}
					w.Header().Set("Upload-Offset", fmt.Sprint(len(wire)))
				}
			}))
			defer server.Close()
			s := &Service{transport: &Transport{baseURL: server.URL, client: server.Client()}, auth: BasicAuth{Username: "account", Password: "secret"}}
			data := []byte("hello")
			ptr, err := s.UploadAttachment(t.Context(), data, "message.txt", "text/plain")
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := decodeAttachment(wire, ptr)
			if err != nil || !bytes.Equal(decoded, data) {
				t.Fatal(decoded, err)
			}
			ptr.Digest[0] ^= 1
			if _, err := decodeAttachment(wire, ptr); err == nil {
				t.Fatal("accepted incorrect digest")
			}
		})
	}
}
