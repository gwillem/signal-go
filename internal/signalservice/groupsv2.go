package signalservice

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/store"
	gproto "google.golang.org/protobuf/proto"
)

// temporalCredential represents an auth credential for a specific redemption time.
type temporalCredential struct {
	Credential     []byte `json:"credential"`
	RedemptionTime int64  `json:"redemptionTime"` // seconds since epoch
}

// credentialResponse is the response from /v1/certificate/auth/group
type credentialResponse struct {
	Credentials []temporalCredential `json:"credentials"`
}

// FetchGroupDetails fetches and decrypts group details from the Groups V2 API.
// This populates the group name and member count.
func (s *Service) FetchGroupDetails(ctx context.Context, group *store.Group) error {
	if len(group.MasterKey) != 32 {
		return fmt.Errorf("invalid master key length: %d", len(group.MasterKey))
	}

	// Derive group secret params from master key
	var masterKey libsignal.GroupMasterKey
	copy(masterKey[:], group.MasterKey)

	secretParams, err := libsignal.DeriveGroupSecretParams(masterKey)
	if err != nil {
		return fmt.Errorf("derive group secret params: %w", err)
	}

	var groupResp proto.GroupResponse
	if err := s.groupRequest(ctx, secretParams, "GET", "", nil, &groupResp); err != nil {
		return err
	}
	return s.decodeGroup(group, secretParams, &groupResp)
}

func (s *Service) decodeGroup(group *store.Group, secretParams libsignal.GroupSecretParams, groupResp *proto.GroupResponse) error {
	groupProto := groupResp.Group
	if groupProto == nil {
		return errors.New("missing group state")
	}
	// An incoming message may have advertised an unverified revision.
	// Prefer the authenticated service state even if its version is lower.
	group.EndorsementsResponse = nil
	group.EndorsementsExpiry = time.Time{}
	group.Description = ""
	group.Expiration = 0
	if err := decodeGroupAccess(group, secretParams, groupProto); err != nil {
		return err
	}
	// Capture group send endorsements if present
	if len(groupResp.GroupSendEndorsementsResponse) > 0 {
		group.EndorsementsResponse = groupResp.GroupSendEndorsementsResponse
		expiry, err := libsignal.EndorsementExpiration(groupResp.GroupSendEndorsementsResponse)
		if err != nil {
			logf(s.logger, "failed to get endorsement expiration: %v", err)
		} else {
			group.EndorsementsExpiry = time.Unix(int64(expiry), 0)
			logf(s.logger, "captured group endorsements, expiry=%v", group.EndorsementsExpiry)
		}
	}

	// Decrypt title
	if len(groupProto.Title) > 0 {
		titleBlob, err := secretParams.DecryptBlob(groupProto.Title)
		if err != nil {
			logf(s.logger, "failed to decrypt group title: %v", err)
		} else {
			// Parse GroupAttributeBlob
			var attrBlob proto.GroupAttributeBlob
			if err := gproto.Unmarshal(titleBlob, &attrBlob); err != nil {
				logf(s.logger, "failed to unmarshal title blob: %v", err)
			} else if title := attrBlob.GetTitle(); title != "" {
				group.Name = title
			}
		}
	}

	group.AvatarURL = groupProto.AvatarUrl
	group.AdminACIs = nil
	for _, encrypted := range [][]byte{groupProto.Description, groupProto.DisappearingMessagesTimer} {
		if len(encrypted) == 0 {
			continue
		}
		plain, e := secretParams.DecryptBlob(encrypted)
		if e != nil {
			continue
		}
		var blob proto.GroupAttributeBlob
		if gproto.Unmarshal(plain, &blob) == nil {
			switch blob.Content.(type) {
			case *proto.GroupAttributeBlob_DescriptionText:
				group.Description = blob.GetDescriptionText()
			case *proto.GroupAttributeBlob_DisappearingMessagesDuration:
				group.Expiration = blob.GetDisappearingMessagesDuration()
			}
		}
	}
	// Update revision
	group.Revision = int(groupProto.Version)

	// Decrypt member ACIs and profile keys
	var memberACIs []string
	for _, member := range groupProto.Members {
		if len(member.UserId) != 65 { // UUID_CIPHERTEXT_LEN
			continue
		}

		var ciphertext [65]byte
		copy(ciphertext[:], member.UserId)
		serviceID, err := secretParams.DecryptServiceID(ciphertext)
		if err != nil {
			logf(s.logger, "failed to decrypt member service id: %v", err)
			continue
		}

		// serviceID is 17 bytes: 1 byte type prefix + 16 byte UUID
		// Type 0x00 = ACI, 0x01 = PNI
		if serviceID[0] != 0x00 || len(serviceID) < 17 {
			continue
		}

		aci := fmt.Sprintf("%x-%x-%x-%x-%x",
			serviceID[1:5], serviceID[5:7], serviceID[7:9], serviceID[9:11], serviceID[11:17])
		memberACIs = append(memberACIs, aci)
		if member.Role == proto.Member_ADMINISTRATOR {
			group.AdminACIs = append(group.AdminACIs, aci)
		}

		// Decrypt and save profile key if available
		if len(member.ProfileKey) == 65 { // PROFILE_KEY_CIPHERTEXT_LEN
			var profileKeyCiphertext [65]byte
			copy(profileKeyCiphertext[:], member.ProfileKey)
			profileKey, err := secretParams.DecryptProfileKey(profileKeyCiphertext, serviceID)
			if err != nil {
				logf(s.logger, "failed to decrypt profile key for %s: %v", aci[:8], err)
				continue
			}

			if err := s.store.SetContactProfileKey(aci, profileKey[:]); err != nil {
				logf(s.logger, "failed to save profile key for %s: %v", aci[:8], err)
			} else {
				logf(s.logger, "saved profile key for group member %s", aci[:8])
			}
		}
	}
	group.MemberACIs = memberACIs

	return nil
}

// getAuthCredentialForToday fetches and processes auth credentials, returning one valid for today.
func (s *Service) getAuthCredentialForToday(ctx context.Context) ([]byte, error) {
	// Load account for ACI/PNI
	acct, err := s.store.LoadAccount()
	if err != nil {
		return nil, fmt.Errorf("load account: %w", err)
	}
	if acct == nil {
		return nil, fmt.Errorf("no account found")
	}

	// Calculate today's timestamp (start of day in seconds)
	now := time.Now().UTC()
	todaySeconds := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Unix()
	endSeconds := todaySeconds + 7*24*60*60 // 7 days

	// Fetch credentials from server
	path := fmt.Sprintf("/v1/certificate/auth/group?redemptionStartSeconds=%d&redemptionEndSeconds=%d",
		todaySeconds, endSeconds)

	body, status, err := s.transport.Get(ctx, path, &s.auth)
	if err != nil {
		return nil, fmt.Errorf("fetch auth credentials: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("fetch auth credentials: status %d: %s", status, body)
	}

	var credResp credentialResponse
	if err := json.Unmarshal(body, &credResp); err != nil {
		return nil, fmt.Errorf("unmarshal credential response: %w", err)
	}

	if len(credResp.Credentials) == 0 {
		return nil, fmt.Errorf("no credentials returned")
	}

	// Find credential for today
	var todayCredential *temporalCredential
	for i := range credResp.Credentials {
		if credResp.Credentials[i].RedemptionTime == todaySeconds {
			todayCredential = &credResp.Credentials[i]
			break
		}
	}
	if todayCredential == nil {
		// Use first credential as fallback
		todayCredential = &credResp.Credentials[0]
	}

	// Receive (verify) the credential
	serverParams, err := libsignal.NewServerPublicParamsFromBase64(groupServerParams(s.staging()))
	if err != nil {
		return nil, fmt.Errorf("get server public params: %w", err)
	}
	defer serverParams.Close()

	// Parse ACI and PNI UUIDs
	aci, err := uuid.Parse(acct.ACI)
	if err != nil {
		return nil, fmt.Errorf("parse ACI: %w", err)
	}

	pni, err := uuid.Parse(acct.PNI)
	if err != nil {
		return nil, fmt.Errorf("parse PNI: %w", err)
	}

	credential, err := serverParams.ReceiveAuthCredentialWithPni(
		[16]byte(aci), [16]byte(pni),
		uint64(todayCredential.RedemptionTime),
		todayCredential.Credential,
	)
	if err != nil {
		return nil, fmt.Errorf("receive auth credential: %w", err)
	}

	return credential, nil
}

var ErrGroupForbidden = errors.New("group access forbidden (403)")

func (s *Service) groupRequest(ctx context.Context, secretParams libsignal.GroupSecretParams, method, suffix string, payload, output gproto.Message) error {
	publicParams, err := secretParams.GetPublicParams()
	if err != nil {
		return fmt.Errorf("get public params: %w", err)
	}

	// Get auth credential for today
	credential, err := s.getAuthCredentialForToday(ctx)
	if err != nil {
		return fmt.Errorf("get auth credential: %w", err)
	}

	// Create auth presentation
	serverParams, err := libsignal.NewServerPublicParamsFromBase64(groupServerParams(s.staging()))
	if err != nil {
		return fmt.Errorf("get server public params: %w", err)
	}
	defer serverParams.Close()

	presentation, err := serverParams.CreateAuthCredentialPresentation(secretParams, credential)
	if err != nil {
		return fmt.Errorf("create auth presentation: %w", err)
	}

	// Build authorization header (HTTP Basic Auth)
	// username = hex(GroupPublicParams)
	// password = hex(AuthCredentialPresentation)
	username := hex.EncodeToString(publicParams[:])
	password := hex.EncodeToString(presentation)

	var data []byte
	if payload != nil {
		data, err = gproto.Marshal(payload)
		if err != nil {
			return err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, storageServiceURL+"/v2/groups/"+suffix, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.SetBasicAuth(username, password)
	req.Header.Set("Accept", "application/x-protobuf")
	if payload != nil {
		req.Header.Set("Content-Type", "application/x-protobuf")
	}
	resp, err := s.storageHTTPClient().Do(req)
	if err != nil {
		// Group link passwords in the request URL must stay out of error logs.
		if suffix != "" {
			return fmt.Errorf("group %s request failed", method)
		}
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		return ErrGroupForbidden
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("group %s: status %d", method, resp.StatusCode)
	}
	const limit = 16 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return err
	}
	if len(body) > limit {
		return errors.New("oversized group response")
	}
	return gproto.Unmarshal(body, output)
}

// FetchAllGroupDetails fetches details for all groups that don't have names yet.
// Groups returning 403 (not a member) are removed from the local store.
func (s *Service) FetchAllGroupDetails(ctx context.Context) (int, error) {
	groups, err := s.store.GetAllGroups()
	if err != nil {
		return 0, fmt.Errorf("get all groups: %w", err)
	}

	updated := 0
	for _, g := range groups {
		// Skip groups that already have names
		if g.Name != "" {
			continue
		}

		if err := s.FetchGroupDetails(ctx, g); err != nil {
			// Remove groups we're no longer a member of
			if errors.Is(err, ErrGroupForbidden) {
				logf(s.logger, "removing group %s: no longer a member", g.GroupID[:8])
				if delErr := s.store.DeleteGroup(g.GroupID); delErr != nil {
					logf(s.logger, "failed to delete group %s: %v", g.GroupID[:8], delErr)
				}
			} else {
				logf(s.logger, "failed to fetch group %s: %v", g.GroupID[:8], err)
			}
			continue
		}

		if err := s.store.SaveGroup(g); err != nil {
			logf(s.logger, "failed to save group %s: %v", g.GroupID[:8], err)
			continue
		}

		logf(s.logger, "fetched group details: %s (name=%q, %d members)", g.GroupID[:8], g.Name, len(g.MemberACIs))
		updated++
	}

	return updated, nil
}
