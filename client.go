// Package signal provides a high-level client for the Signal messenger protocol.
package signal

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"iter"
	"log"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/provisioncrypto"
	"github.com/gwillem/signal-go/internal/signalcrypto"
	"github.com/gwillem/signal-go/internal/signalservice"
	"github.com/gwillem/signal-go/internal/store"
)

// Message represents a received Signal message.
type Message = signalservice.Message

// Group represents a Signal group stored locally.
type Group = store.Group

const (
	defaultProvisioningURL = "wss://chat.signal.org/v1/websocket/provisioning/"
	defaultAPIURL          = "https://chat.signal.org"
	defaultWSURL           = "wss://chat.signal.org"
)

// Client is the main entry point for interacting with Signal.
type Client struct {
	sendLog           bool
	staging           bool
	updatedNumber     atomic.Pointer[string]
	ignoreAvatars     bool
	receiveStories    bool
	trustPolicy       string
	provisioningURL   string
	apiURL            string
	wsURL             string
	tlsConfig         *tls.Config
	httpTransport     *http.Transport
	tlsProxy          *tlsProxy
	dbPath            string
	dataDir           string
	deviceName        string
	debugDir          string
	logger            *log.Logger
	data              *provisioncrypto.ProvisionData
	store             *store.Store
	deviceID          int
	aci               string
	pni               string
	password          string
	number            string
	registrationID    int
	pniRegistrationID int
	service           *signalservice.Service

	// CDSI (Contact Discovery Service) — lazy-initialized on first phone number lookup.
	cdsiOnce sync.Once
	asyncCtx *libsignal.TokioAsyncContext
	connMgr  *libsignal.ConnectionManager
	cdsiErr  error // cached init error
}

// initService creates the Service after credentials are known (called from Link/Load).
func (c *Client) initService() {
	c.store.SetLogger(c.logger)
	c.store.SetTrustPolicy(c.trustPolicy)
	c.updatedNumber.Store(nil)
	c.service = signalservice.NewService(signalservice.ServiceConfig{SendLog: c.sendLog,
		NumberChanged:  func(n string) { c.updatedNumber.Store(&n) },
		ReceiveStories: c.receiveStories, IgnoreAvatars: c.ignoreAvatars,
		APIURL:        c.apiURL,
		WSURL:         c.wsURL,
		HTTPTransport: c.routes(),
		Store:         c.store,
		Auth:          c.auth(),
		LocalACI:      c.aci,
		LocalDeviceID: c.deviceID,
		Logger:        c.logger,
		DebugDir:      c.debugDir,
	})
}

// logf logs a message if the logger is non-nil.
func logf(logger *log.Logger, format string, args ...any) {
	if logger != nil {
		logger.Printf(format, args...)
	}
}

// postLinkSync triggers contact and group sync after linking or registration.
// Errors are logged but not returned — sync can be retried manually.
func (c *Client) postLinkSync(ctx context.Context) {
	if err := c.service.RequestContactSync(ctx); err != nil {
		logf(c.logger, "post-link contact sync request failed: %v", err)
	}
	if n, err := c.service.SyncGroupsFromStorage(ctx); err != nil {
		logf(c.logger, "post-link group sync failed: %v", err)
	} else {
		logf(c.logger, "post-link group sync: %d groups", n)
	}
}

// auth returns the BasicAuth credentials for API requests.
// Used by functions not yet migrated to Service.
func (c *Client) auth() signalservice.BasicAuth {
	return signalservice.BasicAuth{
		Username: fmt.Sprintf("%s.%d", c.aci, c.deviceID),
		Password: c.password,
	}
}

// storeSignedPreKeyFromBytes deserializes to extract the ID, then stores the raw bytes.
func (c *Client) storeSignedPreKeyFromBytes(data []byte, label string) error {
	if len(data) == 0 {
		return nil
	}
	rec, err := libsignal.DeserializeSignedPreKeyRecord(data)
	if err != nil {
		return fmt.Errorf("deserialize %s signed pre-key: %w", label, err)
	}
	defer rec.Destroy()
	id, err := rec.ID()
	if err != nil {
		return fmt.Errorf("%s signed pre-key ID: %w", label, err)
	}
	if err := c.store.StoreSignedPreKey(id, data); err != nil {
		return fmt.Errorf("store %s signed pre-key: %w", label, err)
	}
	return nil
}

// storeKyberPreKeyFromBytes deserializes to extract the ID, then stores the raw bytes.
func (c *Client) storeKyberPreKeyFromBytes(data []byte, label string) error {
	if len(data) == 0 {
		return nil
	}
	rec, err := libsignal.DeserializeKyberPreKeyRecord(data)
	if err != nil {
		return fmt.Errorf("deserialize %s Kyber pre-key: %w", label, err)
	}
	defer rec.Destroy()
	id, err := rec.ID()
	if err != nil {
		return fmt.Errorf("%s Kyber pre-key ID: %w", label, err)
	}
	if err := c.store.StoreKyberPreKey(id, data); err != nil {
		return fmt.Errorf("store %s Kyber pre-key: %w", label, err)
	}
	return nil
}

// Option configures a Client.
type Option func(*Client)

// WithProvisioningURL overrides the default provisioning WebSocket URL.
func WithProvisioningURL(url string) Option {
	return func(c *Client) { c.provisioningURL = url }
}

// WithAPIURL overrides the default REST API URL.
func WithAPIURL(url string) Option {
	return func(c *Client) { c.apiURL = url }
}

// WithTLSConfig overrides the TLS configuration used for connections.
// If nil (the default), Signal's pinned CA certificate is used.
func WithTLSConfig(tc *tls.Config) Option {
	return func(c *Client) { c.tlsConfig = tc }
}

// WithDBPath overrides the database path for persistent storage.
// If not set, defaults to $XDG_DATA_HOME/signal-go/<aci>.db after linking.
func WithDBPath(path string) Option {
	return func(c *Client) { c.dbPath = path }
}

// WithReceiveStories requests story envelopes on authenticated connections.
func WithReceiveStories(enabled bool) Option { return func(c *Client) { c.receiveStories = enabled } }

// WithLogger sets the logger for verbose output.
// If not set, logging is disabled.
func WithLogger(l *log.Logger) Option {
	return func(c *Client) { c.logger = l }
}

// WithDebugDir sets a directory for dumping raw envelope bytes before decryption.
// When set, every received envelope is written as a .bin file for offline inspection.
func WithDebugDir(path string) Option {
	return func(c *Client) { c.debugDir = path }
}

// NewClient creates a new Signal client.
func NewClient(opts ...Option) *Client {
	c := &Client{
		dataDir: store.DefaultDataDir(), deviceName: "signal-go",
		provisioningURL: defaultProvisioningURL,
		apiURL:          defaultAPIURL,
		wsURL:           defaultWSURL,
		tlsConfig:       signalservice.TLSConfig(),
	}
	for _, o := range opts {
		o(c)
	}
	c.httpTransport = &http.Transport{TLSClientConfig: c.tlsConfig, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 15 * time.Second}
	if c.tlsProxy != nil {
		c.httpTransport.DialContext = c.tlsProxy.dial
	}
	return c
}

func (c *Client) setPNI(key []byte) error {
	if len(key) == 0 {
		return nil
	}
	priv, err := libsignal.DeserializePrivateKey(key)
	if err != nil {
		return fmt.Errorf("client: deserialize PNI identity key: %w", err)
	}
	defer priv.Destroy()
	return c.store.SetPNIIdentity(priv, uint32(c.pniRegistrationID))
}

// Open selects an existing account by phone number or ACI.
// It finds the database in the default data directory, opens it, and loads credentials.
func Open(number string, opts ...Option) (*Client, error) {
	c := NewClient(opts...)
	dbPath, err := c.findAccount(number)
	if err != nil {
		return nil, err
	}
	c.dbPath = dbPath
	if err := c.Load(); err != nil {
		return nil, err
	}
	return c, nil
}

// Link connects as a secondary device. It blocks until the primary device
// scans the QR code and completes provisioning, then registers the device
// with the Signal server. The onQR callback is called with the device link
// URI for display as a QR code.
func (c *Client) Link(ctx context.Context, onQR func(uri string)) error {
	return c.LinkWithName(ctx, onQR, func() (string, error) { return c.deviceName, nil })
}

// LinkWithName obtains a device label after provisioning, allowing RPC clients
// to supply it in a second request before this device is registered.
func (c *Client) LinkWithName(ctx context.Context, onQR func(string), name func() (string, error)) error {
	cb := &linkCallbacks{onQR: onQR}
	result, err := signalservice.RunProvisioning(ctx, c.provisioningURL, cb, c.routes())
	if err != nil {
		return fmt.Errorf("client: provisioning: %w", err)
	}
	c.data = result.Data
	if c.data.AccountEntropyPool != "" {
		c.data.MasterKey, err = libsignal.StorageMasterKey(c.data.AccountEntropyPool)
		if err != nil {
			return err
		}
		c.data.AccountEntropyPool = ""
	}

	label, err := name()
	if err != nil {
		return err
	}
	if label == "" {
		label = c.deviceName
	}
	reg, err := signalservice.RegisterLinkedDevice(ctx, c.apiURL, result.Data, label, c.routes())
	if err != nil {
		return fmt.Errorf("client: register device: %w", err)
	}

	c.deviceID = reg.DeviceID
	c.aci = reg.ACI
	c.pni = reg.PNI
	c.password = reg.Password
	c.number = result.Data.Number
	c.registrationID = reg.RegistrationID
	c.pniRegistrationID = reg.PNIRegistrationID

	// Open store and persist credentials.
	if err := c.openStore(); err != nil {
		return fmt.Errorf("client: open store: %w", err)
	}

	// Store pre-keys locally so we can decrypt incoming messages.
	if err := c.storePreKeys(reg); err != nil {
		return fmt.Errorf("client: store pre-keys: %w", err)
	}

	// Set up identity key for the store.
	aciPriv, err := libsignal.DeserializePrivateKey(result.Data.ACIIdentityKeyPrivate)
	if err != nil {
		return fmt.Errorf("client: deserialize identity key: %w", err)
	}
	defer aciPriv.Destroy()
	if err := c.store.SetIdentity(aciPriv, uint32(reg.RegistrationID)); err != nil {
		return fmt.Errorf("client: set identity: %w", err)
	}

	if err := c.setPNI(result.Data.PNIIdentityKeyPrivate); err != nil {
		return err
	}
	if err := c.saveAccount(); err != nil {
		return err
	}
	c.postLinkSync(ctx)
	return nil
}

// Register registers a new Signal account as a primary device.
// The getCode callback is called to prompt the user for the SMS/voice verification code.
// The getCaptcha callback is called if a CAPTCHA challenge is required.
func (c *Client) Register(
	ctx context.Context,
	number string,
	transport string, // "sms" or "voice"
	getCode func() (string, error),
	getCaptcha func() (string, error),
) error {
	reg, err := signalservice.RegisterPrimary(ctx, c.apiURL, number, transport, getCode, getCaptcha, c.routes(), c.logger)
	if err != nil {
		return fmt.Errorf("client: register: %w", err)
	}

	return c.completeRegistration(ctx, number, reg)
}

// RequestRegistration starts a separate register/verify flow. Treat the returned session as private.
func (c *Client) RequestRegistration(ctx context.Context, number string, voice bool, captcha string) (string, error) {
	if !isE164(number) {
		return "", fmt.Errorf("expected E.164 account number")
	}
	transport := "sms"
	if voice {
		transport = "voice"
	}
	return signalservice.RequestRegistration(ctx, c.apiURL, number, transport, func() (string, error) {
		if captcha == "" {
			return "", fmt.Errorf("captcha required, use --captcha")
		}
		return strings.TrimPrefix(captcha, "signalcaptcha://"), nil
	}, c.routes(), c.logger)
}

// VerifyRegistration completes a pending registration and stores credentials.
func (c *Client) VerifyRegistration(ctx context.Context, number, id, code string) error {
	return c.VerifyRegistrationWithPIN(ctx, number, id, code, "")
}

// VerifyRegistrationWithPIN handles a registration lock challenge when present.
func (c *Client) VerifyRegistrationWithPIN(ctx context.Context, number, id, code, pin string) error {
	if !isE164(number) || id == "" || code == "" {
		return fmt.Errorf("account, session and verification code are required")
	}
	return c.finishRegistration(ctx, signalservice.RegistrationOptions{Identifier: number, Session: id, Code: strings.ReplaceAll(code, "-", ""), PIN: pin})
}

// RecoverRegistration registers an account by ACI using the Signal recovery key.
// The caller should use a fresh Client and guard against unintended re-registration.
func (c *Client) RecoverRegistration(ctx context.Context, aci, pool string, totp *int) error {
	id, err := uuid.Parse(aci)
	if err != nil || id == uuid.Nil || pool == "" {
		return fmt.Errorf("recovery requires an ACI and recovery key")
	}
	return c.finishRegistration(ctx, signalservice.RegistrationOptions{Identifier: id.String(), RecoveryKey: pool, TOTP: totp})
}

func (c *Client) finishRegistration(ctx context.Context, o signalservice.RegistrationOptions) error {
	if c.store != nil {
		return fmt.Errorf("use a new client for registration")
	}
	list, err := ListAccounts(c.dataDir)
	if err != nil {
		return err
	}
	for _, info := range list {
		if info.Number != o.Identifier && info.ACI != o.Identifier {
			continue
		}
		if o.Previous != nil {
			return fmt.Errorf("ambiguous registration identifier")
		}
		st, err := store.Open(info.path)
		if err != nil {
			return err
		}
		o.Previous, err = st.LoadAccount()
		st.Close()
		if err != nil {
			return err
		}
		c.dbPath = info.path
	}
	reg, err := signalservice.FinishRegistration(ctx, c.apiURL, o, c.routes(), c.logger)
	if err != nil {
		return err
	}
	number := reg.Number
	if number == "" && o.RecoveryKey == "" {
		number = o.Identifier
	}
	return c.completeRegistration(ctx, number, reg)
}

func (c *Client) completeRegistration(ctx context.Context, number string, reg *signalservice.PrimaryRegistrationResult) error {
	c.deviceID = reg.DeviceID
	c.aci = reg.ACI
	c.pni = reg.PNI
	c.password = reg.Password
	c.number = reg.Number
	c.registrationID = reg.RegistrationID
	c.pniRegistrationID = reg.PNIRegistrationID

	// Open store and persist credentials.
	if err := c.openStore(); err != nil {
		return fmt.Errorf("client: open store: %w", err)
	}

	// Store pre-keys locally.
	if err := c.storePrimaryPreKeys(reg); err != nil {
		return fmt.Errorf("client: store pre-keys: %w", err)
	}

	// Set up identity key for the store.
	aciPriv, err := libsignal.DeserializePrivateKey(reg.ACIIdentityKeyPrivate)
	if err != nil {
		return fmt.Errorf("client: deserialize identity key: %w", err)
	}
	defer aciPriv.Destroy()
	if err := c.store.SetIdentity(aciPriv, uint32(reg.RegistrationID)); err != nil {
		return fmt.Errorf("client: set identity: %w", err)
	}

	if err := c.setPNI(reg.PNIIdentityKeyPrivate); err != nil {
		return err
	}
	// Save account with locally generated identity keys and profile key.
	acct := &store.Account{
		Number:                number,
		ACI:                   reg.ACI,
		PNI:                   reg.PNI,
		Password:              reg.Password,
		DeviceID:              reg.DeviceID,
		RegistrationID:        reg.RegistrationID,
		PNIRegistrationID:     reg.PNIRegistrationID,
		ACIIdentityKeyPrivate: reg.ACIIdentityKeyPrivate,
		ACIIdentityKeyPublic:  reg.ACIIdentityKeyPublic,
		PNIIdentityKeyPrivate: reg.PNIIdentityKeyPrivate,
		PNIIdentityKeyPublic:  reg.PNIIdentityKeyPublic,
		ProfileKey:            reg.ProfileKey,
	}
	previous, err := c.store.LoadAccount()
	if err != nil {
		return err
	}
	if previous != nil && previous.ACI == reg.ACI {
		acct.MasterKey = previous.MasterKey
		acct.AccountEntropyPool = previous.AccountEntropyPool
		acct.MediaRootBackupKey = previous.MediaRootBackupKey
		acct.Username, acct.UsernameLink = previous.Username, previous.UsernameLink
	}
	if len(reg.RecoveredMasterKey) == 32 {
		acct.MasterKey = reg.RecoveredMasterKey
		acct.AccountEntropyPool = reg.AccountEntropyPool
		if len(acct.MediaRootBackupKey) == 0 {
			acct.MediaRootBackupKey = make([]byte, 32)
			rand.Read(acct.MediaRootBackupKey)
		}
	} else if err := signalservice.InitPrimarySecrets(acct); err != nil {
		return fmt.Errorf("client: primary secrets: %w", err)
	}
	if err := c.store.SaveAccount(acct); err != nil {
		return fmt.Errorf("client: save account: %w", err)
	}
	c.initService()
	c.postLinkSync(ctx)
	return nil
}

func (c *Client) storePrimaryPreKeys(reg *signalservice.PrimaryRegistrationResult) error {
	return c.storePreKeysForIdentities(reg.ACISignedPreKey, reg.ACIKyberPreKey, reg.PNISignedPreKey, reg.PNIKyberPreKey)
}

// Load opens an existing database and loads credentials without re-linking.
// If no explicit DB path is set, it discovers the most recent account database
// in the default data directory.
func (c *Client) Load() (loadErr error) {
	defer func() {
		if loadErr != nil && c.store != nil {
			c.Close()
		}
	}()
	if c.dbPath == "" {
		discovered, err := c.findAccount("")
		if err != nil {
			return fmt.Errorf("client: %w", err)
		}
		c.dbPath = discovered
	}
	if c.logger != nil {
		c.logger.Printf("opening database path=%s", c.dbPath)
	}
	if err := c.openStore(); err != nil {
		return fmt.Errorf("client: open store: %w", err)
	}

	acct, err := c.store.LoadAccount()
	if err != nil {
		return fmt.Errorf("client: load account: %w", err)
	}
	if acct == nil {
		return fmt.Errorf("client: no account found in database")
	}

	c.number = acct.Number
	c.aci = acct.ACI
	c.pni = acct.PNI
	c.password = acct.Password
	c.deviceID = acct.DeviceID
	c.registrationID = acct.RegistrationID
	c.pniRegistrationID = acct.PNIRegistrationID

	// Set up ACI identity key for the store.
	identityPriv, err := libsignal.DeserializePrivateKey(acct.ACIIdentityKeyPrivate)
	if err != nil {
		return fmt.Errorf("client: deserialize identity key: %w", err)
	}

	// Log identity key fingerprint for debugging.
	if c.logger != nil {
		if pub, err := identityPriv.PublicKey(); err == nil {
			if data, err := pub.Serialize(); err == nil && len(data) >= 8 {
				c.logger.Printf("loaded identity key fingerprint=%x", data[:8])
			}
			pub.Destroy()
		}
	}

	if err := c.store.SetIdentity(identityPriv, uint32(acct.RegistrationID)); err != nil {
		identityPriv.Destroy()
		return fmt.Errorf("client: set identity: %w", err)
	}
	identityPriv.Destroy()

	if err := c.setPNI(acct.PNIIdentityKeyPrivate); err != nil {
		return err
	}
	c.initService()
	return nil
}

// Close closes the client's database connection and frees CDSI resources.
func (c *Client) Close() error {
	if c.httpTransport != nil {
		c.httpTransport.CloseIdleConnections()
	}
	c.cdsiOnce = sync.Once{}
	c.cdsiErr = nil
	if c.connMgr != nil {
		c.connMgr.Destroy()
		c.connMgr = nil
	}
	if c.asyncCtx != nil {
		c.asyncCtx.Destroy()
		c.asyncCtx = nil
	}
	if c.store != nil {
		err := c.store.Close()
		c.store = nil
		c.service = nil
		return err
	}
	return nil
}

// Number returns the phone number associated with the linked account.
func (c *Client) Number() string {
	if n := c.updatedNumber.Load(); n != nil {
		return *n
	}
	if c.number != "" {
		return c.number
	}
	if c.data != nil {
		return c.data.Number
	}
	return ""
}

// DeviceID returns the device ID assigned during registration.
func (c *Client) DeviceID() int {
	return c.deviceID
}

// ACI returns the Account Identity UUID.
func (c *Client) ACI() string {
	return c.aci
}

// IdentityKey returns our public identity key bytes.
func (c *Client) IdentityKey() ([]byte, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	priv, err := c.store.GetIdentityKeyPair()
	if err != nil {
		return nil, err
	}
	pub, err := priv.PublicKey()
	priv.Destroy()
	if err != nil {
		return nil, err
	}
	defer pub.Destroy()
	return pub.Serialize()
}

// GetIdentityKey returns the stored identity key for a remote party.
func (c *Client) GetIdentityKey(theirUUID string) ([]byte, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	// Create address with device 1 (identity keys are per-account, not per-device)
	addr, err := libsignal.NewAddress(theirUUID, 1)
	if err != nil {
		return nil, err
	}
	defer addr.Destroy()

	pub, err := c.store.GetIdentityKey(addr)
	if err != nil {
		return nil, err
	}
	if pub == nil {
		return nil, fmt.Errorf("no identity key stored for %s", theirUUID)
	}
	defer pub.Destroy()
	return pub.Serialize()
}

// Send sends a text message to the given recipient.
// Recipient can be an ACI UUID (e.g., "550e8400-e29b-41d4-a716-446655440000"),
// an E.164 phone number (e.g., "+31612345678"), or a group ID (64 hex chars).
// For phone numbers, the local contact store is checked first; if not found,
// CDSI (Contact Discovery Service) is used to resolve the number.
// Automatically attempts sealed sender first with fallback to unsealed.
func (c *Client) Send(ctx context.Context, recipient string, text string) error {
	if c.service == nil {
		return fmt.Errorf("client: not linked (call Link or Load first)")
	}
	aci, err := c.resolveRecipient(ctx, recipient)
	if err != nil {
		return err
	}
	return c.service.SendTextMessage(ctx, aci, text)
}

// SendGroup sends a text message to a group.
// The groupID should be the hex-encoded GroupIdentifier (obtained from Groups()).
// Uses sender key encryption for efficient group messaging.
func (c *Client) SendGroup(ctx context.Context, groupID string, text string) error {
	if c.service == nil {
		return fmt.Errorf("client: not linked (call Link or Load first)")
	}
	return c.service.SendGroupMessage(ctx, groupID, text)
}

// resolveRecipient resolves a recipient string to a service ID.
// Accepts a UUID (ACI), a PNI-prefixed UUID ("PNI:uuid"), or an E.164 phone number.
// For phone numbers, first checks the local contact store, then falls back to CDSI lookup.
func (c *Client) resolveRecipient(ctx context.Context, recipient string) (string, error) {
	switch {
	case strings.HasPrefix(recipient, "u:"), strings.HasPrefix(recipient, "https://signal.me/#eu/"):
		_, aci, err := c.LookupUsername(ctx, recipient)
		if err == nil && aci == "" {
			err = fmt.Errorf("username not registered")
		}
		return aci, err
	case isUUID(recipient), isPNIServiceID(recipient):
		return recipient, nil
	case isE164(recipient):
		if c.store == nil {
			return "", fmt.Errorf("client: not linked (call Link or Load first)")
		}
		// Try local contact store first.
		if aci := c.store.LookupACI(recipient); aci != "" {
			return aci, nil
		}
		// Fall back to CDSI lookup.
		return c.cdsiLookup(ctx, recipient)
	default:
		return "", fmt.Errorf("client: invalid recipient format %q (expected UUID or E.164 phone number)", recipient)
	}
}

// ensureCDSI lazily initializes the tokio runtime and connection manager for CDSI lookups.
func (c *Client) ensureCDSI() error {
	c.cdsiOnce.Do(func() {
		logf(c.logger, "initializing CDSI runtime")
		c.asyncCtx, c.cdsiErr = libsignal.NewTokioAsyncContext()
		if c.cdsiErr != nil {
			c.cdsiErr = fmt.Errorf("client: init tokio: %w", c.cdsiErr)
			return
		}
		environment := uint8(libsignal.EnvironmentProduction)
		if c.staging {
			environment = libsignal.EnvironmentStaging
		}
		c.connMgr, c.cdsiErr = libsignal.NewConnectionManager(environment, "signal-go")
		if c.cdsiErr == nil && c.tlsProxy != nil {
			c.cdsiErr = c.connMgr.SetTLSProxy(c.tlsProxy.host, c.tlsProxy.port)
			if c.cdsiErr != nil {
				c.connMgr.Destroy()
				c.connMgr = nil
			}
		}
		if c.cdsiErr != nil {
			c.asyncCtx.Destroy()
			c.asyncCtx = nil
			c.cdsiErr = fmt.Errorf("client: init connection manager: %w", c.cdsiErr)
		}
	})
	return c.cdsiErr
}

// cdsiLookup resolves a single E.164 phone number to a service ID via CDSI.
// Returns ACI if the account is discoverable, PNI otherwise.
func (c *Client) cdsiLookup(ctx context.Context, number string) (string, error) {
	if c.service == nil {
		return "", fmt.Errorf("client: not linked (call Link or Load first)")
	}
	if err := c.ensureCDSI(); err != nil {
		return "", err
	}
	logf(c.logger, "cdsi: resolving %s", number)
	resolved, err := c.service.LookupNumbers(ctx, []string{number}, c.asyncCtx, c.connMgr)
	if err != nil {
		return "", fmt.Errorf("client: cdsi lookup %s: %w", number, err)
	}
	serviceID, ok := resolved[number]
	if !ok {
		return "", fmt.Errorf("client: phone number %s not found on Signal", number)
	}
	return serviceID, nil
}

// isE164 returns true if s looks like an E.164 phone number (+country code + number).
func isE164(s string) bool {
	if len(s) < 8 || s[0] != '+' {
		return false
	}
	for _, r := range s[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// isUUID returns true if s is a valid UUID.
func isUUID(s string) bool {
	_, err := uuid.Parse(s)
	return err == nil
}

// isPNIServiceID returns true if s is a PNI-prefixed service ID (e.g. "PNI:uuid").
func isPNIServiceID(s string) bool {
	return strings.HasPrefix(s, "PNI:") && isUUID(s[4:])
}

// Receive returns an iterator that yields incoming text messages.
// It connects to the authenticated WebSocket and decrypts messages.
// The iterator stops when the context is cancelled or the caller breaks.
func (c *Client) Receive(ctx context.Context) iter.Seq2[Message, error] {
	if c.service == nil {
		return func(yield func(Message, error) bool) {
			yield(Message{}, fmt.Errorf("client: not linked (call Link or Load first)"))
		}
	}
	return func(yield func(Message, error) bool) {
		for m, err := range c.service.ReceiveMessages(ctx) {
			if err == nil && (m.Data == nil || m.Data.Body == nil) {
				continue
			}
			if !yield(m, err) {
				return
			}
		}
	}
}

// ReceiveEvents includes non-text data, edits, stories, typing and receipt events.
func (c *Client) ReceiveEvents(ctx context.Context) iter.Seq2[Message, error] {
	if c.service == nil {
		return c.Receive(ctx)
	}
	return c.service.ReceiveMessages(ctx)
}

// SyncContacts requests a contact sync from the primary device.
// The primary device will respond with a SyncMessage.Contacts that is
// automatically handled by the receive loop, populating the local contact store.
func (c *Client) SyncContacts(ctx context.Context) error {
	if c.service == nil {
		return fmt.Errorf("client: not linked (call Link or Load first)")
	}
	return c.service.RequestContactSync(ctx)
}

// LookupACI returns the ACI UUID for the given E.164 phone number from the local
// contact store. Returns empty string if not found.
func (c *Client) LookupACI(number string) string {
	if c.store == nil {
		return ""
	}
	return c.store.LookupACI(number)
}

// LookupNumber returns the phone number for the given ACI UUID from the local
// contact store. Returns empty string if not found.
func (c *Client) LookupNumber(aci string) string {
	if c.store == nil {
		return ""
	}
	contact, err := c.store.GetContactByACI(aci)
	if err != nil || contact == nil {
		return ""
	}
	return contact.Number
}

// Groups returns all groups this device knows about.
// Groups are discovered incrementally from received group messages.
func (c *Client) Groups() ([]*Group, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	return c.store.GetAllGroups()
}

// GetGroup returns group details by group ID (hex-encoded GroupIdentifier).
// Returns nil if the group is not found.
func (c *Client) GetGroup(groupID string) (*Group, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	return c.store.GetGroup(groupID)
}

// SyncGroups fetches group master keys from the Storage Service and stores them locally.
// This requires the account's master key to be available (set during device linking).
// Returns the number of groups synced.
func (c *Client) SyncGroups(ctx context.Context) (int, error) {
	if c.service == nil {
		return 0, fmt.Errorf("client: not linked (call Link or Load first)")
	}
	return c.service.SyncGroupsFromStorage(ctx)
}

// FetchGroupDetails fetches details (name, members) for all groups that don't have names yet.
// This uses the Groups V2 API which requires zkgroup auth credentials.
// Returns the number of groups updated.
func (c *Client) FetchGroupDetails(ctx context.Context) (int, error) {
	if c.service == nil {
		return 0, fmt.Errorf("client: not linked (call Link or Load first)")
	}
	return c.service.FetchAllGroupDetails(ctx)
}

// DeviceInfo is the public type for device information.
type DeviceInfo = signalservice.DeviceInfo

// Devices returns the list of registered devices for this account.
func (c *Client) Devices(ctx context.Context) ([]DeviceInfo, error) {
	if c.service == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	devices, err := c.service.GetDevices(ctx)
	if err != nil {
		return nil, err
	}
	priv, err := c.store.GetIdentityKeyPair()
	if err != nil {
		return nil, err
	}
	defer priv.Destroy()
	pub, err := priv.PublicKey()
	if err != nil {
		return nil, err
	}
	defer pub.Destroy()
	pair := &libsignal.IdentityKeyPair{PublicKey: pub, PrivateKey: priv}
	for i, device := range devices {
		if device.Name == "" {
			continue
		}
		encrypted, e := base64.RawStdEncoding.DecodeString(strings.TrimRight(device.Name, "="))
		if e != nil {
			continue
		}
		if name, e := provisioncrypto.DecryptDeviceName(encrypted, pair); e == nil {
			devices[i].Name = name
		}
	}
	return devices, nil
}

// UpdateAttributes updates account attributes on the Signal server.
// This can fix message delivery issues by ensuring the unidentifiedAccessKey is set.
func (c *Client) UpdateAttributes(ctx context.Context) error {
	if c.store == nil {
		return fmt.Errorf("client: not linked (call Link or Load first)")
	}
	acct, err := c.store.LoadAccount()
	if err != nil {
		return fmt.Errorf("client: load account: %w", err)
	}
	if acct == nil {
		return fmt.Errorf("client: no account found")
	}

	attrs, err := buildAccountAttributes(acct)
	if err != nil {
		return err
	}
	return c.service.SetAccountAttributes(ctx, attrs)
}

// AccountSettings contains configurable account settings.
type AccountSettings struct {
	// DiscoverableByPhoneNumber controls whether your number can be found via Contact Discovery.
	DiscoverableByPhoneNumber *bool
	// UnrestrictedUnidentifiedAccess allows anyone to send you sealed sender messages.
	UnrestrictedUnidentifiedAccess *bool
}

// UpdateAccountSettings updates account attributes and/or profile settings on the server.
// Only non-nil fields in settings are updated.
func (c *Client) UpdateAccountSettings(ctx context.Context, settings *AccountSettings) error {
	if c.store == nil {
		return fmt.Errorf("client: not linked (call Link or Load first)")
	}
	acct, err := c.store.LoadAccount()
	if err != nil {
		return fmt.Errorf("client: load account: %w", err)
	}
	if acct == nil {
		return fmt.Errorf("client: no account found")
	}

	// Generate profile key if missing (needed for UnidentifiedAccessKey).
	if len(acct.ProfileKey) == 0 {
		if c.logger != nil {
			c.logger.Printf("generating new profile key for account")
		}
		acct.ProfileKey = signalservice.GenerateProfileKey()
		if err := c.store.SaveAccount(acct); err != nil {
			return fmt.Errorf("client: save account with profile key: %w", err)
		}
	}

	// Update account attributes if any attribute settings are provided.
	if settings.DiscoverableByPhoneNumber != nil || settings.UnrestrictedUnidentifiedAccess != nil {
		attrs, err := buildAccountAttributes(acct)
		if err != nil {
			return err
		}

		if settings.DiscoverableByPhoneNumber != nil {
			attrs.DiscoverableByPhoneNumber = settings.DiscoverableByPhoneNumber
		}
		if settings.UnrestrictedUnidentifiedAccess != nil {
			attrs.UnrestrictedUnidentifiedAccess = *settings.UnrestrictedUnidentifiedAccess
		}

		if err := c.service.SetAccountAttributes(ctx, attrs); err != nil {
			return fmt.Errorf("client: set account attributes: %w", err)
		}
	}

	return nil
}

// buildAccountAttributes creates the base AccountAttributes from an account,
// including the derived unidentified access key.
func buildAccountAttributes(acct *store.Account) (*signalservice.AccountAttributes, error) {
	attrs := &signalservice.AccountAttributes{
		RegistrationID:    acct.RegistrationID,
		PNIRegistrationID: acct.PNIRegistrationID,
		Voice:             true,
		Video:             true,
		FetchesMessages:   true,
		Capabilities: signalservice.Capabilities{
			Storage:                  true,
			VersionedExpirationTimer: true,
			AttachmentBackfill:       true,
		},
	}

	if len(acct.ProfileKey) > 0 {
		uak, err := signalcrypto.DeriveAccessKey(acct.ProfileKey)
		if err != nil {
			return nil, fmt.Errorf("client: derive access key: %w", err)
		}
		attrs.UnidentifiedAccessKey = base64.StdEncoding.EncodeToString(uak)
	}

	return attrs, nil
}

// RefreshPreKeys re-uploads local pre-keys to the server.
// Use this if pre-keys on the server are out of sync with local storage.
func (c *Client) RefreshPreKeys(ctx context.Context) error {
	if c.store == nil {
		return fmt.Errorf("client: not linked (call Link or Load first)")
	}
	return c.service.RefreshPreKeys(ctx)
}

func (c *Client) storePreKeys(reg *signalservice.RegistrationResult) error {
	return c.storePreKeysForIdentities(reg.ACISignedPreKey, reg.ACIKyberPreKey, reg.PNISignedPreKey, reg.PNIKyberPreKey)
}

func (c *Client) storePreKeysForIdentities(aciSPK, aciKPK, pniSPK, pniKPK []byte) error {
	if err := c.storeSignedPreKeyFromBytes(aciSPK, "ACI"); err != nil {
		return err
	}
	if err := c.storeKyberPreKeyFromBytes(aciKPK, "ACI"); err != nil {
		return err
	}
	if err := c.storeSignedPreKeyFromBytes(pniSPK, "PNI"); err != nil {
		return err
	}
	return c.storeKyberPreKeyFromBytes(pniKPK, "PNI")
}

func (c *Client) openStore() error {
	dbPath := c.dbPath
	if dbPath == "" {
		// Use per-account DB: $XDG_DATA_HOME/signal-go/<aci>.db
		// If no ACI yet, use default.db (store.Open handles XDG default).
		name := "default"
		if c.aci != "" {
			name = c.aci
		}
		dir := c.dataDir
		if !filepath.IsLocal(name) || filepath.Base(name) != name {
			return fmt.Errorf("invalid account identifier")
		}
		dbPath = filepath.Join(dir, name+".db")
	}

	s, err := store.Open(dbPath)
	if err != nil {
		return fmt.Errorf("open store %s: %w", dbPath, err)
	}
	c.store = s
	c.dbPath = dbPath
	return nil
}

func (c *Client) saveAccount() error {
	if c.store == nil {
		return fmt.Errorf("store not opened")
	}

	acct := &store.Account{
		Number:            c.number,
		ACI:               c.aci,
		PNI:               c.pni,
		Password:          c.password,
		DeviceID:          c.deviceID,
		RegistrationID:    c.registrationID,
		PNIRegistrationID: c.pniRegistrationID,
	}

	if c.data != nil {
		acct.ACIIdentityKeyPrivate = c.data.ACIIdentityKeyPrivate
		acct.ACIIdentityKeyPublic = c.data.ACIIdentityKeyPublic
		acct.PNIIdentityKeyPrivate = c.data.PNIIdentityKeyPrivate
		acct.PNIIdentityKeyPublic = c.data.PNIIdentityKeyPublic
		acct.ProfileKey = c.data.ProfileKey
		acct.MasterKey = c.data.MasterKey
	}

	if err := c.store.SaveAccount(acct); err != nil {
		return fmt.Errorf("save account: %w", err)
	}
	c.initService()
	return nil
}

// ProfileInfo contains basic profile information for display.
type ProfileInfo struct {
	Number     string
	ACI        string
	PNI        string
	DeviceID   int
	ProfileKey []byte
}

// ServerProfile contains decrypted profile data from the server.
type ServerProfile struct {
	Name       string
	About      string
	AboutEmoji string
	Avatar     string // CDN path, empty if no avatar
}

// ProfileInfo returns the current account's profile information.
func (c *Client) ProfileInfo() (*ProfileInfo, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client not loaded")
	}

	acct, err := c.store.LoadAccount()
	if err != nil {
		return nil, fmt.Errorf("load account: %w", err)
	}
	if acct == nil {
		return nil, fmt.Errorf("no account found")
	}

	return &ProfileInfo{
		Number:     acct.Number,
		ACI:        acct.ACI,
		PNI:        acct.PNI,
		DeviceID:   acct.DeviceID,
		ProfileKey: acct.ProfileKey,
	}, nil
}

// GetServerProfile fetches and decrypts the user's profile from the server.
func (c *Client) GetServerProfile(ctx context.Context) (*ServerProfile, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client not loaded")
	}

	acct, err := c.store.LoadAccount()
	if err != nil {
		return nil, fmt.Errorf("load account: %w", err)
	}
	if acct == nil {
		return nil, fmt.Errorf("no account found")
	}
	if len(acct.ProfileKey) == 0 {
		return nil, fmt.Errorf("no profile key available")
	}

	resp, err := c.service.GetProfile(ctx, acct.ACI, acct.ProfileKey)
	if err != nil {
		return nil, err
	}

	// Decrypt profile fields
	cipher, err := signalcrypto.NewProfileCipher(acct.ProfileKey)
	if err != nil {
		return nil, fmt.Errorf("create profile cipher: %w", err)
	}

	name, _ := decryptProfileField(resp.Name, cipher)
	about, _ := decryptProfileField(resp.About, cipher)
	aboutEmoji, _ := decryptProfileField(resp.AboutEmoji, cipher)

	profile := &ServerProfile{
		Avatar:     resp.Avatar,
		Name:       name,
		About:      about,
		AboutEmoji: aboutEmoji,
	}

	return profile, nil
}

// decryptProfileField decodes base64 and decrypts a profile field.
// Returns ("", nil) for empty input, or an error if decode/decrypt fails.
func decryptProfileField(encoded string, cipher *signalcrypto.ProfileCipher) (string, error) {
	if encoded == "" {
		return "", nil
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", fmt.Errorf("decode profile field: %w", err)
	}
	return cipher.DecryptString(data)
}

// SetProfileName sets the profile name on the Signal server.
// If the account doesn't have a profile key, one is generated and saved.
func (c *Client) SetProfileName(ctx context.Context, name string) error {
	return c.SetProfile(ctx, name, nil)
}

// SetProfile updates profile settings on the Signal server.
// If name is empty and numberSharing is nil, this is a no-op.
// If the account doesn't have a profile key, one is generated and saved.
func (c *Client) SetProfile(ctx context.Context, name string, numberSharing *bool) error {
	opts := ProfileUpdate{PhoneNumberSharing: numberSharing}
	if name != "" {
		opts.Name = &name
	}
	return c.UpdateProfile(ctx, opts)
}

// ProfileUpdate preserves fields whose pointers are nil.
type ProfileUpdate = signalservice.ProfileOptions

func (c *Client) UpdateProfile(ctx context.Context, opts ProfileUpdate) error {
	if c.store == nil {
		return fmt.Errorf("client not loaded")
	}

	acct, err := c.store.LoadAccount()
	if err != nil {
		return fmt.Errorf("load account: %w", err)
	}
	if acct == nil {
		return fmt.Errorf("no account found")
	}

	// Generate profile key if missing (for accounts registered before profile key support).
	if len(acct.ProfileKey) == 0 {
		if c.logger != nil {
			c.logger.Printf("generating new profile key for account")
		}
		acct.ProfileKey = signalservice.GenerateProfileKey()
		if err := c.store.SaveAccount(acct); err != nil {
			return fmt.Errorf("save account with profile key: %w", err)
		}
	}

	return c.service.SetProfile(ctx, acct.ACI, acct.ProfileKey, &opts)
}

type linkCallbacks struct {
	onQR func(uri string)
}

func (lc *linkCallbacks) OnLinkURI(uri string) {
	if lc.onQR != nil {
		lc.onQR(uri)
	}
}

// WithIgnoreAvatars leaves existing avatars unchanged during contact sync.
func WithIgnoreAvatars(ignore bool) Option { return func(c *Client) { c.ignoreAvatars = ignore } }

// WithStaging selects Signal's staging service. Use a separate data directory
// for staging credentials. The CLI creates a staging subdirectory automatically.
func WithStaging() Option {
	return func(c *Client) {
		c.staging = true
		c.apiURL = signalservice.StagingAPI
		c.wsURL = "wss://chat.staging.signal.org"
		c.provisioningURL = c.wsURL + "/v1/websocket/provisioning/"
	}
}

func (c *Client) routes() http.RoundTripper {
	if c.staging {
		return signalservice.StagingTransport{Base: c.httpTransport}
	}
	return c.httpTransport
}

// WithSendLog enables temporary direct-message storage for delivery retries.
// The CLI enables this by default. Library clients must opt in.
func WithSendLog(enabled bool) Option { return func(c *Client) { c.sendLog = enabled } }
