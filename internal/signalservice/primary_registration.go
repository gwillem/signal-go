package signalservice

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/signalcrypto"
)

// PrimaryRegistrationResult holds the output of a complete primary device registration.
type PrimaryRegistrationResult struct {
	RecoveredMasterKey, ProfileKey []byte
	ACI                            string
	PNI                            string
	Number                         string
	DeviceID                       int // Always 1 for primary
	Password                       string
	RegistrationID                 int
	PNIRegistrationID              int

	// Identity key pairs (generated locally).
	ACIIdentityKeyPrivate []byte
	ACIIdentityKeyPublic  []byte
	PNIIdentityKeyPrivate []byte
	PNIIdentityKeyPublic  []byte

	// Serialized pre-key records for local storage.
	ACISignedPreKey []byte
	ACIKyberPreKey  []byte
	PNISignedPreKey []byte
	PNIKyberPreKey  []byte
}

// captchaRequiredError is returned when a CAPTCHA challenge is required.
type captchaRequiredError struct {
	SessionID string
}

func (e *captchaRequiredError) Error() string {
	return "captcha required: visit https://signalcaptchas.org/registration/generate.html"
}

// RegisterPrimary orchestrates the full primary device registration flow:
// 1. Create verification session
// 2. Request verification code (SMS or voice)
// 3. Handle CAPTCHA challenges if required
// 4. Submit verification code
// 5. Generate identity keys locally
// 6. Generate pre-keys
// 7. Register account
// 8. Upload pre-keys
//
// The getCode callback is called to prompt the user for the verification code.
// The getCaptcha callback is called if a CAPTCHA challenge is required; it should
// return the token from the signalcaptcha:// redirect URL.
func RegisterPrimary(
	ctx context.Context,
	apiURL string,
	number string,
	transport string, // "sms" or "voice"
	getCode func() (string, error),
	getCaptcha func() (string, error),
	tlsConf *tls.Config,
	logger *log.Logger,
) (*PrimaryRegistrationResult, error) {
	session, err := RequestRegistration(ctx, apiURL, number, transport, getCaptcha, tlsConf, logger)
	if err != nil {
		return nil, err
	}
	// Step 4: Get code from user and submit (PUT /v1/verification/session/{sessionId}/code).
	code, err := getCode()
	if err != nil {
		return nil, fmt.Errorf("primary registration: get code from user: %w", err)
	}
	return VerifyRegistration(ctx, apiURL, number, session, code, tlsConf, logger)
}

// RequestRegistration requests an SMS or voice code and returns its session ID.
func RequestRegistration(ctx context.Context, apiURL, number, transport string, getCaptcha func() (string, error), tlsConf *tls.Config, logger *log.Logger) (string, error) {
	t := NewTransport(apiURL, tlsConf, logger)

	// Step 1: Create verification session (POST /v1/verification/session).
	logf(logger, "creating verification session for %s", number)
	sessionReq := &verificationSessionRequest{Number: number}
	respBody, status, err := t.PostJSON(ctx, "/v1/verification/session", sessionReq, nil)
	if err != nil {
		return "", fmt.Errorf("primary registration: create session: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("primary registration: create session: status %d: %s", status, respBody)
	}
	var session verificationSessionResponse
	if err := json.Unmarshal(respBody, &session); err != nil {
		return "", fmt.Errorf("primary registration: unmarshal session: %w", err)
	}
	if session.ID == "" {
		return "", fmt.Errorf("missing registration session ID")
	}

	// Step 2: Handle CAPTCHA if required before requesting code.
	if slices.Contains(session.RequestedInformation, "captcha") {
		logf(logger, "CAPTCHA required before requesting code")
		captchaToken, err := getCaptcha()
		if err != nil {
			return "", fmt.Errorf("primary registration: get captcha: %w", err)
		}
		// PATCH /v1/verification/session/{sessionId}
		respBody, status, err = t.PatchJSON(ctx, "/v1/verification/session/"+url.PathEscape(session.ID), &updateSessionRequest{
			Captcha: captchaToken,
		}, nil)
		if err != nil {
			return "", fmt.Errorf("primary registration: submit captcha: %w", err)
		}
		if status != http.StatusOK {
			return "", fmt.Errorf("primary registration: submit captcha: status %d: %s", status, respBody)
		}
		if err := json.Unmarshal(respBody, &session); err != nil {
			return "", fmt.Errorf("primary registration: unmarshal session: %w", err)
		}
		logf(logger, "CAPTCHA submitted, session updated: allowedToRequestCode=%v", session.AllowedToRequestCode)
	}

	// Step 3: Request verification code (POST /v1/verification/session/{sessionId}/code).
	if !session.AllowedToRequestCode {
		return "", fmt.Errorf("primary registration: not allowed to request code (session: %+v)", session)
	}
	logf(logger, "requesting %s verification code", transport)
	codeReq := &requestVerificationCodeRequest{Transport: transport, Client: "android-2024-01"}
	respBody, status, err = t.PostJSON(ctx, "/v1/verification/session/"+url.PathEscape(session.ID)+"/code", codeReq, nil)
	if err != nil {
		return "", fmt.Errorf("primary registration: request code: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("primary registration: request code: status %d: %s", status, respBody)
	}
	if err := json.Unmarshal(respBody, &session); err != nil {
		return "", fmt.Errorf("primary registration: unmarshal session: %w", err)
	}
	logf(logger, "verification code requested")

	return session.ID, nil
}

// VerifyRegistration completes a previously requested verification session.
func VerifyRegistration(ctx context.Context, apiURL, number, id, code string, tlsConf *tls.Config, logger *log.Logger) (*PrimaryRegistrationResult, error) {
	return VerifyRegistrationWithPIN(ctx, apiURL, number, id, code, "", tlsConf, logger)
}

func verifySession(ctx context.Context, t *Transport, id, code string) error {
	if id == "" || code == "" {
		return fmt.Errorf("session and verification code required")
	}
	data, status, err := t.PutJSON(ctx, "/v1/verification/session/"+url.PathEscape(id)+"/code", &submitVerificationCodeRequest{Code: code}, nil)
	if err != nil {
		return fmt.Errorf("submit code: %w", err)
	}
	var metadata verificationSessionResponse
	if (status != 200 && status != 409) || json.Unmarshal(data, &metadata) != nil || !metadata.Verified {
		return fmt.Errorf("session not verified (status %d)", status)
	}
	return nil
}

func VerifyRegistrationWithPIN(ctx context.Context, apiURL, number, id, code, pin string, tlsConf *tls.Config, logger *log.Logger) (*PrimaryRegistrationResult, error) {
	t := NewTransport(apiURL, tlsConf, logger)
	if err := verifySession(ctx, t, id, code); err != nil {
		return nil, err
	}
	// Step 5: Generate identity keys locally.
	logf(logger, "generating identity keys")
	aciIdentity, err := libsignal.GenerateIdentityKeyPair()
	if err != nil {
		return nil, fmt.Errorf("primary registration: generate ACI identity: %w", err)
	}
	defer aciIdentity.PrivateKey.Destroy()
	defer aciIdentity.PublicKey.Destroy()

	pniIdentity, err := libsignal.GenerateIdentityKeyPair()
	if err != nil {
		return nil, fmt.Errorf("primary registration: generate PNI identity: %w", err)
	}
	defer pniIdentity.PrivateKey.Destroy()
	defer pniIdentity.PublicKey.Destroy()

	// Serialize identity keys.
	aciPrivBytes, err := aciIdentity.PrivateKey.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize ACI private key: %w", err)
	}
	aciPubBytes, err := aciIdentity.PublicKey.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize ACI public key: %w", err)
	}
	pniPrivBytes, err := pniIdentity.PrivateKey.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize PNI private key: %w", err)
	}
	pniPubBytes, err := pniIdentity.PublicKey.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize PNI public key: %w", err)
	}

	// Step 6: Generate random registration IDs.
	registrationID := generateRegistrationID()
	pniRegistrationID := generateRegistrationID()

	// Step 7: Generate pre-key sets.
	logf(logger, "generating pre-keys")
	aciKeys, err := generatePreKeySet(aciIdentity.PrivateKey, 1, 1)
	if err != nil {
		return nil, fmt.Errorf("primary registration: generate ACI keys: %w", err)
	}
	defer aciKeys.SignedPreKey.Destroy()
	defer aciKeys.KyberLastResort.Destroy()

	pniKeys, err := generatePreKeySet(pniIdentity.PrivateKey, 0x01000001, 0x01000001)
	if err != nil {
		return nil, fmt.Errorf("primary registration: generate PNI keys: %w", err)
	}
	defer pniKeys.SignedPreKey.Destroy()
	defer pniKeys.KyberLastResort.Destroy()

	// Build pre-key entities.
	aciSPK, err := signedPreKeyToEntity(aciKeys.SignedPreKey)
	if err != nil {
		return nil, fmt.Errorf("primary registration: ACI signed pre-key entity: %w", err)
	}
	pniSPK, err := signedPreKeyToEntity(pniKeys.SignedPreKey)
	if err != nil {
		return nil, fmt.Errorf("primary registration: PNI signed pre-key entity: %w", err)
	}
	aciKPK, err := kyberPreKeyToEntity(aciKeys.KyberLastResort)
	if err != nil {
		return nil, fmt.Errorf("primary registration: ACI Kyber entity: %w", err)
	}
	pniKPK, err := kyberPreKeyToEntity(pniKeys.KyberLastResort)
	if err != nil {
		return nil, fmt.Errorf("primary registration: PNI Kyber entity: %w", err)
	}

	// Generate password for Basic auth.
	password := generatePassword()

	// Step 8: Register account.
	// Auth uses phone number as username and the generated password.
	regAuth := BasicAuth{
		Username: number,
		Password: password,
	}

	logf(logger, "registering account")
	discoverable := true
	profileKey := GenerateProfileKey()
	accessKey, err := signalcrypto.DeriveAccessKey(profileKey)
	if err != nil {
		return nil, err
	}
	regReq := &primaryRegistrationRequest{
		SessionID: id,
		AccountAttributes: AccountAttributes{
			UnidentifiedAccessKey:     base64.StdEncoding.EncodeToString(accessKey),
			RegistrationID:            registrationID,
			PNIRegistrationID:         pniRegistrationID,
			Voice:                     true,
			Video:                     true,
			FetchesMessages:           true,
			DiscoverableByPhoneNumber: &discoverable,
			Capabilities: Capabilities{
				Storage:                  true,
				VersionedExpirationTimer: true,
				AttachmentBackfill:       true,
			},
		},
		ACIIdentityKey:        base64.StdEncoding.EncodeToString(aciPubBytes),
		PNIIdentityKey:        base64.StdEncoding.EncodeToString(pniPubBytes),
		ACISignedPreKey:       *aciSPK,
		PNISignedPreKey:       *pniSPK,
		ACIPqLastResortPreKey: *aciKPK,
		PNIPqLastResortPreKey: *pniKPK,
		SkipDeviceTransfer:    true,
	}

	// POST /v1/registration
	respBody, status, err := t.PostJSON(ctx, "/v1/registration", regReq, &regAuth)
	var recovered []byte
	if err == nil && status == http.StatusLocked {
		svc := &Service{transport: t}
		regReq.AccountAttributes.RegistrationLock, recovered, err = svc.recoverRegistrationLock(ctx, respBody, pin)
		if err != nil {
			return nil, err
		}
		respBody, status, err = t.PostJSON(ctx, "/v1/registration", regReq, &regAuth)
	}
	if err != nil {
		return nil, fmt.Errorf("primary registration: register: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("primary registration: register: status %d", status)
	}
	var regResp primaryRegistrationResponse
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		return nil, fmt.Errorf("primary registration: unmarshal registration: %w", err)
	}
	logf(logger, "registered: aci=%s pni=%s number=%s", regResp.UUID, regResp.PNI, regResp.Number)

	// Step 9: Upload pre-keys (primary device is always device 1).
	auth := BasicAuth{
		Username: fmt.Sprintf("%s.1", regResp.UUID),
		Password: password,
	}

	// PUT /v2/keys?identity=aci
	logf(logger, "uploading ACI pre-keys")
	respBody, status, err = t.PutJSON(ctx, "/v2/keys?identity=aci", &PreKeyUpload{
		SignedPreKey:    aciSPK,
		PqLastResortKey: aciKPK,
	}, &auth)
	if err != nil {
		return nil, fmt.Errorf("primary registration: upload ACI keys: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return nil, fmt.Errorf("primary registration: upload ACI keys: status %d: %s", status, respBody)
	}

	// PUT /v2/keys?identity=pni
	logf(logger, "uploading PNI pre-keys")
	respBody, status, err = t.PutJSON(ctx, "/v2/keys?identity=pni", &PreKeyUpload{
		SignedPreKey:    pniSPK,
		PqLastResortKey: pniKPK,
	}, &auth)
	if err != nil {
		return nil, fmt.Errorf("primary registration: upload PNI keys: %w", err)
	}
	if status != http.StatusOK && status != http.StatusNoContent {
		return nil, fmt.Errorf("primary registration: upload PNI keys: status %d: %s", status, respBody)
	}

	// Serialize pre-key records for local storage.
	aciSPKBytes, err := aciKeys.SignedPreKey.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize ACI signed pre-key: %w", err)
	}
	aciKPKBytes, err := aciKeys.KyberLastResort.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize ACI Kyber pre-key: %w", err)
	}
	pniSPKBytes, err := pniKeys.SignedPreKey.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize PNI signed pre-key: %w", err)
	}
	pniKPKBytes, err := pniKeys.KyberLastResort.Serialize()
	if err != nil {
		return nil, fmt.Errorf("primary registration: serialize PNI Kyber pre-key: %w", err)
	}

	return &PrimaryRegistrationResult{
		ProfileKey: profileKey, RecoveredMasterKey: recovered,
		ACI:                   regResp.UUID,
		PNI:                   regResp.PNI,
		Number:                regResp.Number,
		DeviceID:              1,
		Password:              password,
		RegistrationID:        registrationID,
		PNIRegistrationID:     pniRegistrationID,
		ACIIdentityKeyPrivate: aciPrivBytes,
		ACIIdentityKeyPublic:  aciPubBytes,
		PNIIdentityKeyPrivate: pniPrivBytes,
		PNIIdentityKeyPublic:  pniPubBytes,
		ACISignedPreKey:       aciSPKBytes,
		ACIKyberPreKey:        aciKPKBytes,
		PNISignedPreKey:       pniSPKBytes,
		PNIKyberPreKey:        pniKPKBytes,
	}, nil
}
