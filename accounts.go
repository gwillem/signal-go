package signal

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/proto"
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
