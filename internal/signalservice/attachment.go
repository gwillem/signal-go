package signalservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	pb "google.golang.org/protobuf/proto"

	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
)

// downloadAttachment downloads and decrypts an attachment from Signal's CDN.
func downloadAttachment(ctx context.Context, ptr *proto.AttachmentPointer, tlsConf *tls.Config) ([]byte, error) {
	if ptr == nil {
		return nil, fmt.Errorf("attachment: nil pointer")
	}

	key := ptr.GetKey()
	if len(key) != 64 {
		return nil, fmt.Errorf("attachment: invalid key length %d", len(key))
	}

	url, err := signalcrypto.AttachmentURL(ptr)
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("attachment: create request: %w", err)
	}

	client := &http.Client{Timeout: 2 * time.Minute}
	if tlsConf != nil {
		client.Transport = &http.Transport{TLSClientConfig: tlsConf}
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("attachment: download: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("attachment: download status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxAttachmentSize*11/10+1))
	if err != nil {
		return nil, fmt.Errorf("attachment: read body: %w", err)
	}

	if len(data) > MaxAttachmentSize*11/10 {
		return nil, fmt.Errorf("attachment too large")
	}
	return decodeAttachment(data, ptr)
}

// MaxAttachmentSize bounds the memory consumed by a single transfer.
const MaxAttachmentSize = 100 << 20

func decodeAttachment(data []byte, ptr *proto.AttachmentPointer) ([]byte, error) {
	if len(ptr.Digest) > 0 {
		sum := sha256.Sum256(data)
		if !bytes.Equal(sum[:], ptr.Digest) {
			return nil, fmt.Errorf("attachment digest mismatch")
		}
	}
	plain, err := signalcrypto.DecryptAttachment(data, ptr.Key)
	if err != nil {
		return nil, err
	}
	if ptr.Size != nil {
		if uint64(ptr.GetSize()) > uint64(len(plain)) {
			return nil, fmt.Errorf("truncated attachment")
		}
		plain = plain[:ptr.GetSize()]
	}
	if len(plain) > MaxAttachmentSize {
		return nil, fmt.Errorf("attachment too large")
	}
	return plain, nil
}

type uploadForm struct {
	CDN      uint32            `json:"cdn"`
	Key      string            `json:"key"`
	Headers  map[string]string `json:"headers"`
	Location string            `json:"signedUploadLocation"`
}

func (s *Service) DownloadAttachment(ctx context.Context, ptr *proto.AttachmentPointer) ([]byte, error) {
	return downloadAttachment(ctx, ptr, s.tlsConfig)
}

func (s *Service) UploadAttachment(ctx context.Context, data []byte, name, mediaType string) (*proto.AttachmentPointer, error) {
	if len(data) > MaxAttachmentSize {
		return nil, fmt.Errorf("attachment too large")
	}
	wire, key, digest, err := signalcrypto.EncryptAttachment(data)
	if err != nil {
		return nil, err
	}
	var form uploadForm
	status, err := s.transport.GetJSON(ctx, fmt.Sprintf("/v4/attachments/form/upload?uploadLength=%d", len(wire)), &s.auth, &form)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("attachment form: status %d", status)
	}
	if form.Key == "" {
		return nil, fmt.Errorf("missing attachment key")
	}
	if err = form.upload(ctx, s.transport.client, wire); err != nil {
		return nil, err
	}
	id := uuid.New()
	return &proto.AttachmentPointer{
		AttachmentIdentifier: &proto.AttachmentPointer_CdnKey{CdnKey: form.Key}, CdnNumber: &form.CDN, Key: key, Digest: digest, Size: pb.Uint32(uint32(len(data))), ContentType: &mediaType, FileName: &name, ClientUuid: id[:], UploadTimestamp: pb.Uint64(uint64(time.Now().UnixMilli())),
	}, nil
}

// Upload only to the signed CDN endpoints. Never forward the chat credentials.
func (f uploadForm) upload(ctx context.Context, httpClient *http.Client, wire []byte) error {
	c := *httpClient
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, address string, body []byte, formHeaders bool) (http.Header, error) {
		req, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		if req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil {
			return nil, fmt.Errorf("invalid attachment upload URL")
		}
		if formHeaders {
			for k, v := range f.Headers {
				if !strings.EqualFold(k, "host") {
					req.Header.Set(k, v)
				}
			}
		}
		switch f.CDN {
		case 2:
			req.Header.Set("Content-Type", "application/octet-stream")
			if method == "PUT" {
				req.Header.Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(body)-1, len(body)))
			}
		case 3:
			req.Header.Set("Content-Type", "application/offset+octet-stream")
			req.Header.Set("Tus-Resumable", "1.0.0")
			req.Header.Set("Upload-Length", strconv.Itoa(len(body)))
		default:
			return nil, fmt.Errorf("unsupported CDN %d", f.CDN)
		}
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return nil, fmt.Errorf("attachment upload: status %d", resp.StatusCode)
		}
		return resp.Header, nil
	}
	if f.CDN == 2 {
		h, err := request("POST", f.Location, nil, true)
		if err != nil {
			return err
		}
		_, err = request("PUT", h.Get("Location"), wire, false)
		return err
	}
	h, err := request("POST", f.Location, wire, true)
	if err != nil {
		return err
	}
	if h.Get("Upload-Offset") != strconv.Itoa(len(wire)) {
		return fmt.Errorf("incomplete CDN upload")
	}
	return nil
}
