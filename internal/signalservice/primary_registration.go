package signalservice

import (
	"context"

	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/store"
	"log"
	"net/http"
	"net/url"
	"slices"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/signalcrypto"
)

// PrimaryRegistrationResult holds the output of a complete primary device registration.
type PrimaryRegistrationResult struct {
	AccountEntropyPool             string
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
// 8. Return serialized pre-keys for local persistence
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
	httpTransport http.RoundTripper,
	logger *log.Logger,
) (*PrimaryRegistrationResult, error) {
	session, err := RequestRegistration(ctx, apiURL, number, transport, getCaptcha, httpTransport, logger)
	if err != nil {
		return nil, err
	}
	// Step 4: Get code from user and submit (PUT /v1/verification/session/{sessionId}/code).
	code, err := getCode()
	if err != nil {
		return nil, fmt.Errorf("primary registration: get code from user: %w", err)
	}
	return VerifyRegistration(ctx, apiURL, number, session, code, httpTransport, logger)
}

// RequestRegistration requests an SMS or voice code and returns its session ID.
func RequestRegistration(ctx context.Context, apiURL, number, transport string, getCaptcha func() (string, error), httpTransport http.RoundTripper, logger *log.Logger) (string, error) {
	t := NewTransport(apiURL, httpTransport, logger)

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
func VerifyRegistration(ctx context.Context, apiURL, number, id, code string, httpTransport http.RoundTripper, logger *log.Logger) (*PrimaryRegistrationResult, error) {
	return VerifyRegistrationWithPIN(ctx, apiURL, number, id, code, "", httpTransport, logger)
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

func VerifyRegistrationWithPIN(ctx context.Context, apiURL, number, id, code, pin string, httpTransport http.RoundTripper, logger *log.Logger) (*PrimaryRegistrationResult, error) {
	return FinishRegistration(ctx, apiURL, RegistrationOptions{Identifier: number, Session: id, Code: code, PIN: pin}, httpTransport, logger)
}

type RegistrationOptions struct {
	Identifier, Session, Code, PIN, RecoveryKey string
	TOTP                                        *int
	Previous                                    *store.Account
}

// registrationIdentity returns a pair whose private and public keys the caller must destroy.
func registrationIdentity(data []byte) (*libsignal.IdentityKeyPair, error) {
	if len(data) == 0 {
		return libsignal.GenerateIdentityKeyPair()
	}
	k, err := libsignal.DeserializePrivateKey(data)
	if err != nil {
		return nil, err
	}
	pub, err := k.PublicKey()
	if err != nil {
		k.Destroy()
		return nil, err
	}
	return &libsignal.IdentityKeyPair{PrivateKey: k, PublicKey: pub}, nil
}

func FinishRegistration(ctx context.Context, apiURL string, o RegistrationOptions, httpTransport http.RoundTripper, logger *log.Logger) (*PrimaryRegistrationResult, error) {
	t := NewTransport(apiURL, httpTransport, logger)
	var master []byte
	var previous store.Account
	if o.Previous != nil {
		previous = *o.Previous
	}
	if o.RecoveryKey != "" {
		aci, err := uuid.Parse(o.Identifier)
		if err != nil || aci == uuid.Nil || o.Session != "" || o.TOTP != nil && (*o.TOTP < 0 || *o.TOTP > 999999) {
			return nil, fmt.Errorf("recovery requires an ACI and an optional six-digit TOTP")
		}
		o.Identifier = aci.String()
		master, err = libsignal.StorageMasterKey(o.RecoveryKey)
		if err != nil {
			return nil, err
		}
	} else {
		if o.Session == "" || o.Code == "" || o.TOTP != nil {
			return nil, fmt.Errorf("invalid verification session")
		}
		if err := verifySession(ctx, t, o.Session, o.Code); err != nil {
			return nil, err
		}
	}
	// Step 5: Generate identity keys locally.
	logf(logger, "generating identity keys")
	aciIdentity, err := registrationIdentity(previous.ACIIdentityKeyPrivate)
	if err != nil {
		return nil, fmt.Errorf("primary registration: generate ACI identity: %w", err)
	}
	defer aciIdentity.PrivateKey.Destroy()
	defer aciIdentity.PublicKey.Destroy()

	pniIdentity, err := registrationIdentity(previous.PNIIdentityKeyPrivate)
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
	// Use the ACI for recovery and the number for SMS or voice registration.
	regAuth := BasicAuth{
		Username: o.Identifier,
		Password: password,
	}

	logf(logger, "registering account")
	discoverable := true
	profileKey := previous.ProfileKey
	if len(profileKey) != 32 {
		profileKey = GenerateProfileKey()
	}
	accessKey, err := signalcrypto.DeriveAccessKey(profileKey)
	if err != nil {
		return nil, err
	}
	regReq := &primaryRegistrationRequest{
		SessionID: o.Session,
		AccountAttributes: AccountAttributes{
			UnidentifiedAccessKey:     base64.StdEncoding.EncodeToString(accessKey),
			RegistrationID:            registrationID,
			PNIRegistrationID:         pniRegistrationID,
			Voice:                     true,
			Video:                     true,
			FetchesMessages:           true,
			DiscoverableByPhoneNumber: &discoverable,
			Capabilities: Capabilities{
				Storage: true, SPQR: true, OptionalPhoneNumber: true,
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

	if len(master) == 32 {
		password, err := libsignal.RegistrationRecoveryPassword([32]byte(master))
		if err != nil {
			return nil, err
		}
		regReq.RecoveryPassword = base64.StdEncoding.EncodeToString(password[:])
		regReq.AccountAttributes.RecoveryPassword = regReq.RecoveryPassword
		regReq.AccountAttributes.DiscoverableByPhoneNumber = nil
		regReq.TOTP = o.TOTP
	}
	// POST /v1/registration
	respBody, status, err := t.PostJSON(ctx, "/v1/registration", regReq, &regAuth)
	if err == nil && status == http.StatusLocked {
		if len(master) == 32 {
			token, e := libsignal.RegistrationLockToken([32]byte(master))
			if e != nil {
				return nil, e
			}
			regReq.AccountAttributes.RegistrationLock = hex.EncodeToString(token[:])
		} else {
			svc := &Service{transport: t}
			regReq.AccountAttributes.RegistrationLock, master, err = svc.recoverRegistrationLock(ctx, respBody, o.PIN)
			if err != nil {
				return nil, err
			}
		}
		respBody, status, err = t.PostJSON(ctx, "/v1/registration", regReq, &regAuth)
	}
	if err != nil {
		return nil, fmt.Errorf("primary registration: register: %w", err)
	}
	if status == 441 {
		return nil, fmt.Errorf("recovery requires a valid six-digit --totp")
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("primary registration: register: status %d", status)
	}
	var regResp primaryRegistrationResponse
	if err := json.Unmarshal(respBody, &regResp); err != nil {
		return nil, fmt.Errorf("primary registration: unmarshal registration: %w", err)
	}
	aci, err := uuid.Parse(regResp.UUID)
	if err != nil || aci == uuid.Nil || o.RecoveryKey != "" && aci.String() != o.Identifier || previous.ACI != "" && previous.ACI != aci.String() {
		return nil, fmt.Errorf("registration returned an unexpected account identifier")
	}
	regResp.UUID = aci.String()
	if regResp.PNI == "" {
		pniPrivBytes = nil
		pniPubBytes = nil
		pniRegistrationID = 0
	}
	// The server accepted both signed keys and last-resort keys in the atomic
	// registration request. Persist the credentials before any follow-up calls.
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

	if regResp.PNI == "" {
		pniSPKBytes = nil
		pniKPKBytes = nil
	}
	return &PrimaryRegistrationResult{
		ProfileKey:            profileKey,
		RecoveredMasterKey:    master,
		AccountEntropyPool:    o.RecoveryKey,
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
