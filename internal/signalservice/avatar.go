package signalservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"time"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/store"
	pb "google.golang.org/protobuf/proto"
)

const maxAvatar = 10 << 20

type cdnForm struct{ Key, Credential, ACL, Algorithm, Date, Policy, Signature string }

// uploadCDN0 sends a signed multipart form without account credentials.
// The file must be the final part of the signed upload.
func (s *Service) uploadCDN0(ctx context.Context, form cdnForm, contentType string, encrypted []byte) error {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, pair := range [][2]string{{"acl", form.ACL}, {"key", form.Key}, {"policy", form.Policy}, {"Content-Type", contentType}, {"x-amz-algorithm", form.Algorithm}, {"x-amz-credential", form.Credential}, {"x-amz-date", form.Date}, {"x-amz-signature", form.Signature}} {
		if pair[1] == "" {
			return fmt.Errorf("missing signed form field %s", pair[0])
		}
		if err := writer.WriteField(pair[0], pair[1]); err != nil {
			return err
		}
	}
	part, err := writer.CreatePart(textproto.MIMEHeader{"Content-Disposition": {`form-data; name="file"; filename="file"`}, "Content-Type": {contentType}})
	if err != nil {
		return err
	}
	if _, err = part.Write(encrypted); err != nil {
		return err
	}
	if err = writer.Close(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", signalcrypto.CDNBaseURL+"/", &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	client := *s.transport.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("CDN upload: status %d", resp.StatusCode)
	}
	return nil
}

func (s *Service) uploadAvatar(ctx context.Context, data, formBody []byte, cipher *signalcrypto.ProfileCipher) error {
	var form cdnForm
	if err := json.Unmarshal(formBody, &form); err != nil {
		return err
	}
	encrypted, err := cipher.Encrypt(data, len(data))
	if err != nil {
		return err
	}
	return s.uploadCDN0(ctx, form, http.DetectContentType(data), encrypted)
}

func (s *Service) ProfileAvatar(ctx context.Context, aci string, key []byte) ([]byte, error) {
	profile, err := s.GetProfile(ctx, aci, key)
	if err != nil {
		return nil, err
	}
	if profile.Avatar == "" {
		return nil, errors.New("profile has no avatar")
	}
	cipher, err := signalcrypto.NewProfileCipher(key)
	if err != nil {
		return nil, err
	}
	data, err := s.downloadCDN(ctx, profile.Avatar, maxAvatar)
	if err != nil {
		return nil, err
	}
	return cipher.Decrypt(data)
}

func (s *Service) GroupAvatar(ctx context.Context, g *store.Group) ([]byte, error) {
	if err := s.FetchGroupDetails(ctx, g); err != nil {
		return nil, err
	}
	if g.AvatarURL == "" {
		return nil, errors.New("group has no avatar")
	}
	data, err := s.downloadCDN(ctx, g.AvatarURL, maxAvatar)
	if err != nil {
		return nil, err
	}
	params, err := libsignal.DeriveGroupSecretParams(libsignal.GroupMasterKey(g.MasterKey))
	if err != nil {
		return nil, err
	}
	plain, err := params.DecryptBlob(data)
	if err != nil {
		return nil, err
	}
	var blob proto.GroupAttributeBlob
	if err = pb.Unmarshal(plain, &blob); err != nil {
		return nil, err
	}
	if len(blob.GetAvatar()) == 0 {
		return nil, errors.New("invalid group avatar")
	}
	return blob.GetAvatar(), nil
}
