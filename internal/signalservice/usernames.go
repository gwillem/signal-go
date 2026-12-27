package signalservice

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
)

// LookupUsername accepts a username or Signal share link. Only the server
// identifier and the username hash leave the device, never the link entropy.
// An unknown username returns an empty ACI without an error.
func (s *Service) LookupUsername(ctx context.Context, value string) (name, aci string, err error) {
	name = strings.TrimPrefix(value, "u:")
	if host, encoded, ok := strings.Cut(strings.TrimPrefix(name, "https://"), "#eu/"); ok {
		b, e := base64.RawURLEncoding.DecodeString(encoded)
		if e != nil || len(b) != 48 || strings.TrimSuffix(host, "/") != "signal.me" {
			return "", "", fmt.Errorf("invalid username link")
		}
		id, _ := uuid.FromBytes(b[32:])
		var link struct {
			Encrypted string `json:"usernameLinkEncryptedValue"`
		}
		status, e := s.transport.GetJSON(ctx, "/v1/accounts/username_link/"+id.String(), nil, &link)
		if status == http.StatusNotFound {
			return "", "", nil
		}
		if e != nil {
			return "", "", e
		}
		if status != http.StatusOK {
			return "", "", fmt.Errorf("username link: status %d", status)
		}
		data, e := base64.RawURLEncoding.DecodeString(strings.TrimRight(link.Encrypted, "="))
		if e != nil {
			return "", "", fmt.Errorf("invalid username link response")
		}
		name, e = libsignal.DecryptUsernameLink(b[:32], data)
		if e != nil {
			return "", "", e
		}
	}
	hash, e := libsignal.UsernameHash(name)
	if e != nil {
		return "", "", e
	}
	var response struct {
		UUID string `json:"uuid"`
	}
	status, e := s.transport.GetJSON(ctx, "/v1/accounts/username_hash/"+base64.RawURLEncoding.EncodeToString(hash), nil, &response)
	if status == http.StatusNotFound {
		return name, "", nil
	}
	if e != nil {
		return "", "", e
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("username lookup: status %d", status)
	}
	id, e := uuid.Parse(response.UUID)
	if e != nil || id == uuid.Nil {
		return "", "", fmt.Errorf("invalid username lookup response")
	}
	return name, id.String(), nil
}

func (s *Service) SubmitRateLimitChallenge(ctx context.Context, challenge, captcha string) error {
	captcha = strings.TrimPrefix(captcha, "signalcaptcha://")
	if challenge == "" || captcha == "" {
		return fmt.Errorf("challenge and captcha are required")
	}
	_, status, err := s.transport.PutJSON(ctx, "/v1/challenge", map[string]string{"type": "captcha", "token": challenge, "captcha": captcha}, &s.auth)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("submit challenge: status %d", status)
	}
	return nil
}
