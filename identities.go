package signal

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/store"
)

// WithTrustNewIdentities sets the policy before loading the account.
// "on-first-use" is the default. "never" requires manual verification.
// "always" explicitly accepts even changed identity keys.
func WithTrustNewIdentities(policy string) Option {
	return func(c *Client) { c.trustPolicy = policy }
}

// Identity describes a locally stored public identity. Added is in milliseconds
// since the Unix epoch, or zero for records from before timestamp tracking.
type Identity struct {
	Address, Number, TrustLevel, SafetyNumber string
	Key, Scannable                            []byte
	Added                                     int64
}

// Identities lists stored public keys. An empty address selects all identities.
func (c *Client) Identities(address string) ([]Identity, error) {
	if c.store == nil {
		return nil, fmt.Errorf("client: not loaded")
	}
	if isE164(address) {
		address = c.store.LookupACI(address)
		if address == "" {
			return nil, nil
		}
	}
	rows, err := c.store.Identities(address)
	if err != nil {
		return nil, err
	}
	local, err := c.IdentityKey()
	if err != nil {
		return nil, err
	}
	own, err := uuid.Parse(c.ACI())
	if err != nil {
		return nil, err
	}
	out := make([]Identity, 0, len(rows))
	for _, row := range rows {
		id := Identity{Address: row.Address, Number: c.LookupNumber(row.Address), Key: row.Key, Added: row.Added, TrustLevel: "UNTRUSTED"}
		switch row.Trust {
		case store.Verified:
			id.TrustLevel = "TRUSTED_VERIFIED"
		case store.Trusted:
			id.TrustLevel = "TRUSTED_UNVERIFIED"
		}
		if remote, e := uuid.Parse(row.Address); e == nil {
			id.SafetyNumber, id.Scannable, err = libsignal.Fingerprint(own, remote, local, row.Key)
			if err != nil {
				return nil, err
			}
		}
		out = append(out, id)
	}
	return out, nil
}

// TrustIdentity checks a safety number, a hex-encoded public key or the
// peer's QR payload. Accepting a key without verification requires trustAll.
func (c *Client) TrustIdentity(recipient, code string, trustAll bool) error {
	return c.trustIdentity(recipient, code, trustAll, nil)
}

// TrustIdentityAndSync applies the same local check as TrustIdentity, then
// sends a padded null message to the peer and a verification sync to other
// devices. A delivery failure leaves the local decision in effect.
func (c *Client) TrustIdentityAndSync(ctx context.Context, recipient, code string, trustAll bool) error {
	return c.trustIdentity(recipient, code, trustAll, func(id Identity) {
		if err := c.service.SyncVerification(ctx, id.Address, id.Key, !trustAll || id.TrustLevel == "TRUSTED_VERIFIED"); err != nil {
			logf(c.logger, "identity verification sync failed: %v", err)
		}
	})
}

func (c *Client) trustIdentity(recipient, code string, trustAll bool, sync func(Identity)) error {
	code = strings.ReplaceAll(code, " ", "")
	if recipient == "" || (code != "") == trustAll {
		return fmt.Errorf("specify one recipient and exactly one verification mode")
	}
	ids, err := c.Identities(recipient)
	if err != nil {
		return err
	}
	if len(ids) != 1 {
		return fmt.Errorf("no stored identity for recipient")
	}
	id := ids[0]
	if !trustAll {
		var matches bool
		switch len(code) {
		case 60:
			matches = code == id.SafetyNumber
		case 66:
			key, e := hex.DecodeString(code)
			matches = e == nil && bytes.Equal(key, id.Key)
		default:
			scan, e := base64.StdEncoding.DecodeString(code)
			if e == nil && len(scan) > 0 && len(id.Scannable) > 0 {
				matches, err = libsignal.CompareFingerprints(id.Scannable, scan)
				if err != nil {
					return err
				}
			}
		}
		if !matches {
			return fmt.Errorf("verification code does not match stored identity")
		}
	}
	if err := c.store.TrustIdentity(id.Address, id.Key, !trustAll); err != nil {
		return err
	}
	if sync != nil {
		sync(id)
	}
	return nil
}
