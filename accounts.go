package signal

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/proto"
	"github.com/gwillem/signal-go/internal/signalservice"
	"github.com/gwillem/signal-go/internal/store"
)

// WithDataDir selects the directory for Go account databases.
func WithDataDir(dir string) Option {
	return func(c *Client) {
		if dir != "" {
			c.dataDir = dir
		}
	}
}

// WithDeviceName sets the label shown on the primary phone when linking.
func WithDeviceName(name string) Option {
	return func(c *Client) {
		if name != "" {
			c.deviceName = name
		}
	}
}

// AccountInfo identifies a local account without exposing credentials.
type AccountInfo struct {
	Number string
	ACI    string
	path   string
}

// ListAccounts reads account metadata without initializing or migrating databases.
func ListAccounts(dir string) ([]AccountInfo, error) {
	if dir == "" {
		dir = store.DefaultDataDir()
	}
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var accounts []AccountInfo
	for _, e := range entries {
		if !e.Type().IsRegular() || filepath.Ext(e.Name()) != ".db" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		number, aci, err := store.AccountIdentifiers(path)
		if err != nil {
			return nil, fmt.Errorf("read account %s: %w", path, err)
		}
		if aci != "" {
			accounts = append(accounts, AccountInfo{number, aci, path})
		}
	}
	return accounts, nil
}

func (c *Client) findAccount(id string) (string, error) {
	accounts, err := ListAccounts(c.dataDir)
	if err != nil {
		return "", err
	}
	if id == "" {
		if len(accounts) == 1 {
			return accounts[0].path, nil
		}
		if len(accounts) == 0 {
			return "", fmt.Errorf("no account database found in %s (run 'signal-cli link' first)", c.dataDir)
		}
		return "", fmt.Errorf("multiple accounts found, specify --account")
	}
	if u, err := uuid.Parse(id); err == nil {
		id = u.String()
	}
	var match string
	for _, a := range accounts {
		if id == a.ACI || id == a.Number || "+"+strings.TrimPrefix(id, "+") == a.Number {
			if match != "" {
				return "", fmt.Errorf("multiple accounts match %s", id)
			}
			match = a.path
		}
	}
	if match == "" {
		return "", fmt.Errorf("no account found for %s", id)
	}
	return match, nil
}

// LookupNumbers performs a fresh contact discovery request for E.164 numbers.
func (c *Client) LookupNumbers(ctx context.Context, numbers []string) (map[string]string, error) {
	if c.service == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	for _, number := range numbers {
		if !isE164(number) {
			return nil, fmt.Errorf("invalid number %q", number)
		}
	}
	if err := c.ensureCDSI(); err != nil {
		return nil, err
	}
	return c.service.LookupNumbers(ctx, numbers, c.asyncCtx, c.connMgr)
}

// ContactInfo omits the private profile key.
type ContactInfo struct{ ACI, Number, Name string }

func (c *Client) Contacts() ([]ContactInfo, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	contacts, err := c.store.ListContacts()
	if err != nil {
		return nil, err
	}
	result := make([]ContactInfo, len(contacts))
	for i, x := range contacts {
		result[i] = ContactInfo{x.ACI, x.Number, x.Name}
	}
	return result, nil
}

func (c *Client) UpdateContact(ctx context.Context, recipient, name string) error {
	if c.store == nil {
		return fmt.Errorf("client: not loaded")
	}
	id, err := c.resolveRecipient(ctx, recipient)
	if err != nil {
		return err
	}
	return c.store.SetContactName(id, name)
}

func (c *Client) RemoveContact(recipient string) error {
	if c.store == nil {
		return fmt.Errorf("client: not loaded")
	}
	return c.store.RemoveContact(recipient)
}

// ResolveRecipient returns a service ID for a phone number, ACI or PNI.
func (c *Client) ResolveRecipient(ctx context.Context, recipient string) (string, error) {
	return c.resolveRecipient(ctx, recipient)
}

// SendContent sends a structured Signal message with a shared payload and envelope timestamp.
// Use a hex group identifier for group targets.
func (c *Client) SendContent(ctx context.Context, target string, group bool, content *proto.Content, timestamp uint64, notifySelf, noUrgent bool) error {
	if c.service == nil {
		return fmt.Errorf("client: not loaded")
	}
	if !group {
		id, err := c.resolveRecipient(ctx, target)
		if err != nil {
			return err
		}
		target = id
	}
	return c.service.SendContent(ctx, target, group, content, timestamp, notifySelf, noUrgent)
}

// UploadAttachment encrypts an attachment before sending it to the CDN.
func (c *Client) UploadAttachment(ctx context.Context, data []byte, name, mediaType string) (*proto.AttachmentPointer, error) {
	if c.service == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	return c.service.UploadAttachment(ctx, data, name, mediaType)
}

func (c *Client) DownloadAttachment(ctx context.Context, ptr *proto.AttachmentPointer) ([]byte, error) {
	if c.service == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	return c.service.DownloadAttachment(ctx, ptr)
}

// LookupUsername resolves a username or username link. The returned ACI is
// empty when the link or username is no longer registered.
func (c *Client) LookupUsername(ctx context.Context, username string) (string, string, error) {
	if c.service == nil {
		return "", "", fmt.Errorf("client: not loaded")
	}
	return c.service.LookupUsername(ctx, username)
}

// SubmitRateLimitChallenge submits a solved CAPTCHA for a proof-required response.
func (c *Client) SubmitRateLimitChallenge(ctx context.Context, challenge, captcha string) error {
	if c.service == nil {
		return fmt.Errorf("client: not loaded")
	}
	return c.service.SubmitRateLimitChallenge(ctx, challenge, captcha)
}

// SendContacts sends the contact list to linked devices.
func (c *Client) SendContacts(ctx context.Context) error {
	if c.service == nil {
		return fmt.Errorf("client: not loaded")
	}
	return c.service.SendContacts(ctx)
}

// RequestSync requests contacts, block list, configuration and keys from the primary.
func (c *Client) RequestSync(ctx context.Context) error {
	if c.service == nil {
		return fmt.Errorf("client: not loaded")
	}
	return c.service.RequestSync(ctx)
}

// Configuration controls account-wide messaging preferences.
type Configuration = store.Configuration

func (c *Client) UpdateConfiguration(ctx context.Context, cfg Configuration) error {
	if c.service == nil {
		return fmt.Errorf("client: not loaded")
	}
	return c.service.UpdateConfiguration(ctx, cfg)
}

// BlockList returns blocked ACIs, numbers and hex group IDs.
func (c *Client) BlockList() (store.BlockList, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	return c.store.BlockList()
}

// SetBlocked changes the primary account's block list and syncs it to linked devices.
func (c *Client) SetBlocked(ctx context.Context, recipients, groups []string, blocked bool) error {
	if c.service == nil || c.deviceID != 1 {
		return fmt.Errorf("this command requires a primary device")
	}
	var ids []string
	for _, recipient := range recipients {
		id, err := c.resolveRecipient(ctx, recipient)
		if err != nil {
			return err
		}
		if id == c.ACI() {
			return fmt.Errorf("cannot block self")
		}
		if isUUID(id) {
			ids = append(ids, id)
		}
		number := c.LookupNumber(id)
		if isE164(recipient) {
			number = recipient
		}
		if number != "" {
			ids = append(ids, number)
		} else if !isUUID(id) {
			return fmt.Errorf("expected a number or ACI")
		}
	}
	for _, id := range groups {
		group, err := c.store.GetGroup(id)
		if err != nil {
			return err
		}
		if group == nil {
			return fmt.Errorf("unknown group")
		}
		ids = append(ids, id)
	}
	return c.service.SetBlocked(ctx, ids, blocked)
}

// RefreshGroup returns current group metadata and membership from Groups V2.
func (c *Client) RefreshGroup(ctx context.Context, id string) (*Group, error) {
	g, err := c.GetGroup(id)
	if err != nil {
		return nil, err
	}
	if g == nil {
		return nil, fmt.Errorf("unknown group")
	}
	if err = c.service.FetchGroupDetails(ctx, g); err != nil {
		return nil, err
	}
	if err = c.store.SaveGroup(g); err != nil {
		return nil, err
	}
	return g, nil
}

// Avatar retrieves an address-book image, an encrypted Signal profile photo
// or a group image. For groups id is the hex group identifier.
func (c *Client) Avatar(ctx context.Context, kind, id string) ([]byte, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	if kind == "group-id" {
		g, err := c.GetGroup(id)
		if err != nil {
			return nil, err
		}
		if g == nil {
			return nil, fmt.Errorf("unknown group")
		}
		return c.service.GroupAvatar(ctx, g)
	}
	if id == c.Number() {
		id = c.ACI()
	}
	if isE164(id) {
		id = c.LookupACI(id)
	}
	if id == "" {
		return nil, fmt.Errorf("unknown contact")
	}
	if kind == "contact" {
		return c.store.ContactAvatar(id)
	}
	if kind != "profile" {
		return nil, fmt.Errorf("unknown avatar type")
	}
	var key []byte
	if id == c.ACI() {
		info, err := c.ProfileInfo()
		if err != nil {
			return nil, err
		}
		key = info.ProfileKey
	} else {
		contact, err := c.store.GetContactByACI(id)
		if err != nil {
			return nil, err
		}
		if contact != nil {
			key = contact.ProfileKey
		}
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("no profile key available")
	}
	return c.service.ProfileAvatar(ctx, id, key)
}

// AttachmentPointer identifies an encrypted file uploaded to the Signal CDN.
type AttachmentPointer = proto.AttachmentPointer
type Content = proto.Content
type DataMessage = proto.DataMessage

// SendStory posts an uploaded file to one group (hex ID) or to eligible
// address book contacts when group is empty.
func (c *Client) SendStory(ctx context.Context, group string, file *AttachmentPointer, replies bool, timestamp uint64) ([]string, error) {
	if c.service == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	return c.service.SendStory(ctx, group, file, replies, timestamp)
}

// StartChangeNumber requests verification for a primary account's new number.
func (c *Client) StartChangeNumber(ctx context.Context, number string, voice bool, captcha string) error {
	if c.service == nil || c.deviceID != 1 {
		return fmt.Errorf("number change requires a primary account")
	}
	if !isE164(number) || len(number) > 16 || number == c.Number() {
		return fmt.Errorf("specify a different E.164 number")
	}
	return c.service.StartChangeNumber(ctx, number, voice, captcha)
}

// FinishChangeNumber verifies and commits a pending number change.
func (c *Client) FinishChangeNumber(ctx context.Context, number, code, pin string) error {
	if c.service == nil || c.deviceID != 1 {
		return fmt.Errorf("number change requires a primary account")
	}
	if !isE164(number) || len(number) > 16 || code == "" {
		return fmt.Errorf("new number and verification code required")
	}
	return c.service.FinishChangeNumber(ctx, number, code, pin)
}

// EndSession archives local sessions without sending a message to the recipient.
func (c *Client) EndSession(ctx context.Context, recipient string) error {
	if c.store == nil {
		return fmt.Errorf("client: not loaded")
	}
	id, err := c.ResolveRecipient(ctx, recipient)
	if err != nil {
		return err
	}
	return c.store.EndSessions(id)
}

type ContactPatch = store.ContactPatch
type ContactDetails struct {
	ContactInfo
	Given, Family, NickGiven, NickFamily, Note string
	HasProfileKey                              bool
	Hidden                                     bool
	Expiration                                 uint32
}

func (c *Client) ContactDetails() ([]ContactDetails, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	rows, err := c.store.ListContacts()
	if err != nil {
		return nil, err
	}
	result := make([]ContactDetails, 0, len(rows))
	for _, r := range rows {
		result = append(result, ContactDetails{ContactInfo: ContactInfo{ACI: r.ACI, Name: r.Name, Number: r.Number}, Given: r.Given, Family: r.Family, HasProfileKey: r.HasProfileKey, NickGiven: r.NickGiven, NickFamily: r.NickFamily, Note: r.Note, Hidden: r.Hidden, Expiration: r.Expiration})
	}
	return result, nil
}

func (c *Client) PatchContact(ctx context.Context, recipient string, p ContactPatch, expiration *uint32) error {
	if c.service == nil {
		return fmt.Errorf("client: not loaded")
	}
	id, err := c.resolveRecipient(ctx, recipient)
	if err != nil {
		return err
	}
	if expiration != nil {
		if err = c.service.UpdateExpiration(ctx, id, *expiration); err != nil {
			return err
		}
	}
	return c.store.PatchContact(id, p)
}

func (c *Client) HideContact(id string) error {
	if c.store == nil {
		return fmt.Errorf("client: not loaded")
	}
	return c.store.HideContact(id)
}

func (c *Client) ForgetContact(id string) error {
	if c.store == nil {
		return fmt.Errorf("client: not loaded")
	}
	return c.store.ForgetContact(id)
}

// ErrGroupForbidden indicates the current account cannot read a group.
var ErrGroupForbidden = signalservice.ErrGroupForbidden

// ProfileName returns the display name of a contact. It uses the address book
// name if there is one and otherwise fetches the profile, which requires a
// known profile key. RefreshGroup stores the profile keys of group members.
func (c *Client) ProfileName(ctx context.Context, aci string) (string, error) {
	if c.service == nil {
		return "", fmt.Errorf("client: not loaded")
	}
	return c.service.ProfileName(ctx, aci)
}
