package signal

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/provisioncrypto"
)

func (c *Client) manageDevice(ctx context.Context, op libsignal.DeviceOperation, id int, encrypted []byte) error {
	if c.service == nil {
		return errors.New("client: not loaded")
	}
	if err := c.ensureCDSI(); err != nil {
		return err
	}
	return libsignal.ManageDevice(ctx, c.asyncCtx, c.connMgr, c.aci, c.deviceID, c.password, op, id, encrypted)
}

// UpdateDevice changes this device's label or, on a primary, a linked device's label.
func (c *Client) UpdateDevice(ctx context.Context, id int, name string) error {
	if c.store == nil {
		return errors.New("client: not loaded")
	}
	if id < 1 || id > 127 || strings.TrimSpace(name) == "" {
		return errors.New("valid device ID and device name required")
	}
	if c.deviceID != 1 && id != c.deviceID {
		return errors.New("only a primary device can rename another device")
	}
	priv, err := c.store.GetIdentityKeyPair()
	if err != nil {
		return err
	}
	defer priv.Destroy()
	pub, err := priv.PublicKey()
	if err != nil {
		return err
	}
	defer pub.Destroy()
	encrypted, err := provisioncrypto.EncryptDeviceName(name, &libsignal.IdentityKeyPair{PublicKey: pub, PrivateKey: priv})
	if err != nil {
		return err
	}
	return c.manageDevice(ctx, libsignal.RenameDevice, id, encrypted)
}

// RemoveDevice unlinks a secondary device from the primary.
func (c *Client) RemoveDevice(ctx context.Context, id int) error {
	if c.deviceID != 1 {
		return errors.New("this command requires a primary device")
	}
	if id <= 1 || id > 127 {
		return errors.New("expected a linked device ID")
	}
	return c.manageDevice(ctx, libsignal.RemoveDevice, id, nil)
}

// Unregister disables message delivery. With deleteAccount it permanently
// deletes the account on the server. It never removes the local database.
func (c *Client) Unregister(ctx context.Context, deleteAccount bool) error {
	op := libsignal.UnregisterDevice
	if deleteAccount {
		if c.deviceID != 1 {
			return errors.New("deleting an account requires a primary device")
		}
		op = libsignal.DeleteAccount
	}
	if err := c.manageDevice(ctx, op, 0, nil); err != nil {
		return err
	}
	acct, err := c.store.LoadAccount()
	if err != nil {
		return err
	}
	if acct == nil {
		return errors.New("missing local account")
	}
	acct.Unregistered = true
	return c.store.SaveAccount(acct)
}

// DeleteLocalAccountData closes and removes this Go database. The caller
// must stop other uses of the client before invoking it.
func (c *Client) DeleteLocalAccountData(ignoreRegistered bool) error {
	if c.store == nil || c.dbPath == "" {
		return errors.New("client: not loaded")
	}
	acct, err := c.store.LoadAccount()
	if err != nil {
		return err
	}
	if acct == nil || acct.ACI != c.ACI() {
		return errors.New("account changed")
	}
	if !acct.Unregistered && !ignoreRegistered {
		return fmt.Errorf("account still registered, use --ignore-registered to delete local data anyway")
	}
	if err = c.Close(); err != nil {
		return err
	}
	for _, suffix := range []string{"-shm", "-wal", "-journal", ""} {
		if err = os.Remove(c.dbPath + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// AddDevice authorizes a new secondary from its private device link URI.
func (c *Client) AddDevice(ctx context.Context, uri string) error {
	if c.service == nil {
		return errors.New("client: not loaded")
	}
	return c.service.AddDevice(ctx, uri)
}

// SetPIN saves a recovery backup and enables registration lock on a primary.
func (c *Client) SetPIN(ctx context.Context, pin string) error { return c.changePIN(ctx, pin, false) }

// RemovePIN removes recovery data and clears registration lock.
func (c *Client) RemovePIN(ctx context.Context) error { return c.changePIN(ctx, "", true) }

func (c *Client) changePIN(ctx context.Context, pin string, remove bool) error {
	if c.service == nil || c.deviceID != 1 {
		return errors.New("registration PIN requires a primary account")
	}
	if err := c.ensureCDSI(); err != nil {
		return err
	}
	return c.service.ChangePIN(ctx, pin, remove, func(key []byte) error {
		return libsignal.RegistrationLock(ctx, c.asyncCtx, c.connMgr, c.aci, c.password, key, remove)
	})
}

// ChangeUsername accepts a nickname or full username. A nil value deletes it.
func (c *Client) ChangeUsername(ctx context.Context, value *string) (name, link string, err error) {
	if c.store == nil {
		return "", "", errors.New("client: not loaded")
	}
	if err = c.ensureCDSI(); err != nil {
		return "", "", err
	}
	name, link, err = libsignal.ChangeUsername(ctx, c.asyncCtx, c.connMgr, c.aci, c.deviceID, c.password, value)
	if err == nil {
		err = c.store.SetUsername(name, link)
	}
	return
}
