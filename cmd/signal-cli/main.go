// Command signal-cli implements the native Signal CLI and JSON-RPC entry points.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/google/uuid"
	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/signalservice"
	"github.com/gwillem/signal-go/internal/store"
)

// The release workflow sets this from the signal-go tag at link time.
var version = "0.14.11-go"

type object = map[string]any
type result struct {
	value any
	plain string
}

func empty() result { return result{object{}, ""} }
func (r result) write(w io.Writer, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(w).Encode(r.value)
	}
	if r.plain != "" {
		_, err := fmt.Fprint(w, r.plain)
		return err
	}
	return nil
}

type account struct {
	dir string
	*client.Client
	mu        sync.Mutex
	receivers int
	deleted   bool
}
type app struct {
	disableSendLog bool
	staging        bool
	proxy          client.Option
	ignoreAvatars  bool
	receiveStories bool
	dir, id, trust string
	logger         *log.Logger
	mu             sync.Mutex
	accounts       map[string]*account
}

func (a *app) clientOptions() []client.Option {
	opts := []client.Option{client.WithSendLog(!a.disableSendLog), client.WithDataDir(a.dir), client.WithReceiveStories(a.receiveStories), client.WithIgnoreAvatars(a.ignoreAvatars), client.WithLogger(a.logger), client.WithTrustNewIdentities(a.trust)}
	if a.staging {
		opts = append(opts, client.WithStaging())
	}
	if a.proxy != nil {
		opts = append(opts, a.proxy)
	}
	return opts
}

func (a *app) newClient(extra ...client.Option) *client.Client {
	return client.NewClient(append(a.clientOptions(), extra...)...)
}

func (a *app) open(id string) (*account, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if acc := a.accounts[id]; acc != nil {
		if id == "" || id == acc.ACI() || strings.TrimPrefix(id, "+") == strings.TrimPrefix(acc.Number(), "+") {
			return acc, nil
		}
		delete(a.accounts, id)
	}
	var c *client.Client
	var err error
	if id == "" {
		c = a.newClient()
		err = c.Load()
	} else {
		c, err = client.Open(id, a.clientOptions()...)
	}
	if err != nil {
		return nil, err
	}
	if a.accounts == nil {
		a.accounts = map[string]*account{}
	}
	acc := a.accounts[c.ACI()]
	if acc == nil {
		acc = &account{Client: c, dir: a.dir}
	} else {
		c.Close()
	}
	a.accounts[id] = acc
	a.accounts[acc.ACI()] = acc
	if acc.Number() != "" {
		a.accounts[acc.Number()] = acc
	}
	return acc, nil
}
func (a *app) close() {
	for id, c := range a.accounts {
		if id == c.ACI() {
			c.Close()
		}
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr)
	cancel()
	os.Exit(code)
}

func run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(stderr, err); return exitCode(err) }
	g, cmd, p, err := parse(args)
	if err != nil {
		return fail(err)
	}
	if g.yes("help") || p.yes("help") {
		fmt.Fprintln(out, usage(cmd))
		return 0
	}
	if err = applyConfig(g, configFiles()); err != nil {
		return fail(err)
	}
	asJSON := g.get("output") == "json"
	if g.has("output") && !asJSON && g.get("output") != "plain-text" {
		return fail(errors.New("invalid output mode"))
	}
	if g.has("service-environment") && g.get("service-environment") != "live" && g.get("service-environment") != "staging" {
		return fail(errors.New("expected live or staging"))
	}
	switch g.get("trust-new-identities") {
	case "", "on-first-use", "always", "never":
	default:
		return fail(errors.New("invalid trust policy"))
	}
	a := &app{disableSendLog: g.yes("disable-send-log"), ignoreAvatars: p.yes("ignore-avatars"), receiveStories: !p.yes("ignore-stories"), trust: g.get("trust-new-identities"), dir: g.get("data-dir"), id: g.get("account")}
	if g.has("tls-proxy") {
		a.proxy, err = client.WithTLSProxy(g.get("tls-proxy"))
		if err != nil {
			return fail(err)
		}
	}
	if a.dir == "" {
		a.dir = g.get("config")
	}
	if a.dir == "" {
		a.dir = store.DefaultDataDir()
	}
	if g.get("service-environment") == "staging" {
		a.staging = true
		a.dir = filepath.Join(a.dir, "staging")
	}
	if g.yes("verbose") {
		a.logger = log.New(stderr, "", log.LstdFlags)
	}
	if path := g.get("log-file"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return fail(err)
		}
		defer f.Close()
		a.logger = log.New(f, "", log.LstdFlags)
	}
	if g.yes("scrub-log") && a.logger != nil {
		a.logger.SetOutput(scrubWriter{a.logger.Writer()})
	}
	defer a.close()
	switch cmd {
	case "link":
		if a.id != "" {
			return fail(errors.New("link cannot be used with --account"))
		}
		c := a.newClient(client.WithDeviceName(p.get("name")))
		defer c.Close()
		err = c.Link(ctx, func(uri string) { fmt.Fprintln(out, uri) })
		if err == nil {
			fmt.Fprintln(out, "Associated with:", identifier(c.Number(), c.ACI()))
		}
	case "jsonRpc", "daemon":
		err = a.serve(ctx, cmd, p, in, out, stderr, asJSON)
	case "receive":
		err = a.receive(ctx, p, out, stderr, asJSON)
	default:
		if cmd == "send" && !p.yes("end-session") {
			if p.has("message") && p.yes("message-from-stdin") {
				return fail(errors.New("specify only one message source"))
			}
			if p.yes("message-from-stdin") || (!p.has("message") && !p.has("attachment") && !p.has("sticker") && !p.has("quote-timestamp")) {
				b, e := io.ReadAll(io.LimitReader(in, 1<<20+1))
				if e != nil {
					return fail(e)
				}
				if len(b) > 1<<20 {
					return fail(errors.New("input exceeds 1 MiB"))
				}
				p["message"] = []string{string(b)}
			}
		}
		r, e := a.execute(ctx, a.id, cmd, p)
		if r.value != nil {
			if werr := r.write(out, asJSON); werr != nil {
				return fail(werr)
			}
		}
		err = e
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		return fail(err)
	}
	return 0
}

func exitCode(err error) int {
	var limit *signalservice.RateLimitError
	var ffi *libsignal.Error
	var network net.Error
	var path *os.PathError
	switch {
	case errors.As(err, &limit):
		return 5
	case errors.Is(err, signalservice.ErrCaptchaRejected):
		return 6
	case errors.Is(err, signalservice.ErrUnregistered), errors.As(err, &network), errors.As(err, &path), errors.Is(err, io.ErrUnexpectedEOF):
		return 3
	case errors.As(err, &ffi):
		switch ffi.Code {
		case libsignal.ErrorInternal:
			return 2
		case libsignal.ErrorUntrustedIdentity:
			return 4
		case libsignal.ErrorRateLimited, libsignal.ErrorRateLimitChallenge:
			return 5
		}
		if ffi.IsNetworkError() {
			return 3
		}
	}
	// Some older service methods still return a formatted HTTP status.
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "untrusted identity"):
		return 4
	case strings.Contains(s, "status 429") || strings.Contains(s, "rate limited"):
		return 5
	case strings.Contains(s, "submit captcha: status"):
		return 6
	case strings.Contains(s, "status ") || strings.Contains(s, "dial ") || strings.Contains(s, "connection"):
		return 3
	}
	return 1
}

func identifier(number, id string) string {
	if number != "" {
		return number
	}
	return id
}
func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func address(number, id string) object {
	return object{"number": nullable(number), "uuid": nullable(id), "username": nil}
}
func groupBase64(id string) string {
	b, _ := hex.DecodeString(id)
	return base64.StdEncoding.EncodeToString(b)
}
func groupHex(id string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(id)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("invalid group ID %q", id)
	}
	return hex.EncodeToString(b), nil
}

func (a *app) execute(ctx context.Context, id, cmd string, p options) (result, error) {
	rows := []object{}
	var text strings.Builder
	switch cmd {
	case "version":
		return result{object{"version": version}, "signal-cli " + version + "\n"}, nil
	case "listAccounts":
		list, err := client.ListAccounts(a.dir)
		if err != nil {
			return result{}, err
		}
		for _, acc := range list {
			rows = append(rows, object{"number": nullable(acc.Number), "aci": acc.ACI})
			if acc.Number != "" {
				fmt.Fprintln(&text, "Number:", acc.Number)
			} else {
				fmt.Fprintln(&text, "ACI:", acc.ACI)
			}
		}
		return result{rows, text.String()}, nil
	case "register", "verify":
		// A cached client would keep using the old credentials after re-registration.
		a.mu.Lock()
		defer a.mu.Unlock()
		for _, acc := range a.accounts {
			if id == acc.ACI() || id == acc.Number() {
				return result{}, errors.New("close this account before registering again")
			}
		}
		return a.registration(ctx, id, cmd, p)
	}
	acc, err := a.open(id)
	if err != nil {
		return result{}, err
	}
	acc.mu.Lock()
	defer acc.mu.Unlock()
	if acc.deleted {
		return result{}, errors.New("account was deleted")
	}
	c := acc.Client
	switch cmd {
	case "startChangeNumber":
		return empty(), c.StartChangeNumber(ctx, p.get("recipient"), p.yes("voice"), p.get("captcha"))
	case "finishChangeNumber":
		return empty(), c.FinishChangeNumber(ctx, p.get("recipient"), p.get("verification-code"), p.get("pin"))
	case "setPin":
		return empty(), c.SetPIN(ctx, p.get("recipient"))
	case "removePin":
		return empty(), c.RemovePIN(ctx)
	case "addDevice":
		return empty(), c.AddDevice(ctx, p.get("uri"))
	case "updateDevice", "removeDevice":
		device, err := p.integer("device-id", 0)
		if err != nil || device < 1 || device > 127 {
			return result{}, errors.New("valid device ID required")
		}
		if cmd == "removeDevice" {
			return empty(), c.RemoveDevice(ctx, int(device))
		}
		return empty(), c.UpdateDevice(ctx, int(device), p.get("device-name"))
	case "unregister":
		return empty(), c.Unregister(ctx, p.yes("delete-account"))
	case "deleteLocalAccountData":
		if acc.receivers > 0 {
			return result{}, errors.New("stop receiving before deleting local account data")
		}
		if err := c.DeleteLocalAccountData(p.yes("ignore-registered")); err != nil {
			return result{}, err
		}
		acc.deleted = true
		a.mu.Lock()
		for key, item := range a.accounts {
			if item == acc {
				delete(a.accounts, key)
			}
		}
		a.mu.Unlock()
		return empty(), os.RemoveAll(acc.attachmentDir())

	case "block", "unblock":
		var groups []string
		for _, g := range p["group-id"] {
			id, err := groupHex(g)
			if err != nil {
				return result{}, err
			}
			groups = append(groups, id)
		}
		return empty(), c.SetBlocked(ctx, p["recipient"], groups, cmd == "block")
	case "updateConfiguration":
		var cfg client.Configuration
		for key, ptr := range map[string]**bool{"read-receipts": &cfg.ReadReceipts, "unidentified-delivery-indicators": &cfg.UnidentifiedDeliveryIndicators, "typing-indicators": &cfg.TypingIndicators, "link-previews": &cfg.LinkPreviews} {
			if !p.has(key) {
				continue
			}
			value, err := strconv.ParseBool(p.get(key))
			if err != nil {
				return result{}, err
			}
			*ptr = &value
		}
		return empty(), c.UpdateConfiguration(ctx, cfg)
	case "listIdentities":
		ids, err := c.Identities(p.get("number"))
		if err != nil {
			return result{}, err
		}
		for _, id := range ids {
			var parts []string
			for i := 0; i < len(id.SafetyNumber); i += 5 {
				parts = append(parts, id.SafetyNumber[i:i+5])
			}
			safety := strings.Join(parts, " ")
			key := hex.EncodeToString(id.Key)
			rows = append(rows, object{"number": nullable(id.Number), "uuid": id.Address, "trustLevel": id.TrustLevel, "addedTimestamp": id.Added, "fingerprint": key, "safetyNumber": nullable(safety), "scannableSafetyNumber": nullable(base64.StdEncoding.EncodeToString(id.Scannable))})
			fmt.Fprintf(&text, "%s: %s Added: %d Fingerprint: %s Safety Number: %s\n", identifier(id.Number, id.Address), id.TrustLevel, id.Added, key, safety)
		}
	case "trust":
		if p.has("verified-safety-number") && p.has("verified-fingerprint") {
			return result{}, errors.New("specify only one verification code")
		}
		return empty(), c.TrustIdentityAndSync(ctx, p.get("recipient"), p.get("verified-safety-number")+p.get("verified-fingerprint"), p.yes("trust-all-known-keys"))
	case "uploadStickerPack", "addStickerPack", "listStickerPacks", "getSticker":
		return stickers(ctx, c, cmd, p)
	case "getAttachment":
		return acc.getAttachment(p)
	case "listDevices":
		devices, err := c.Devices(ctx)
		if err != nil {
			return result{}, err
		}
		for _, d := range devices {
			rows = append(rows, object{"id": d.ID, "name": nullable(d.Name), "createdTimestamp": d.Created, "lastSeenTimestamp": d.LastSeen})
			fmt.Fprintf(&text, "Device %d: %s\n", d.ID, d.Name)
		}
	case "sendStory":
		return sendStory(ctx, c, p)
	case "joinGroup", "updateGroup", "quitGroup", "terminateGroup":
		return manageGroup(ctx, c, cmd, p)
	case "listGroups":
		for _, v := range p["group-id"] {
			if _, err := groupHex(v); err != nil {
				return result{}, err
			}
		}
		blocked, err := c.BlockList()
		if err != nil {
			return result{}, err
		}
		groups, err := c.Groups()
		if err != nil {
			return result{}, err
		}
		for _, g := range groups {
			gid := groupBase64(g.GroupID)
			if p.has("group-id") && !slices.Contains(p["group-id"], gid) {
				continue
			}
			row := object{"id": gid, "name": g.Name, "isBlocked": blocked.Contains(g.GroupID)}
			fresh, err := c.RefreshGroup(ctx, g.GroupID)
			if err == nil {
				g = fresh
			} else if !errors.Is(err, client.ErrGroupForbidden) {
				return result{}, err
			}
			describeGroup(c, g, row)
			rows = append(rows, row)
			if p.yes("detailed") {
				fmt.Fprintln(&text, groupDescription(c, g, gid, row))
			} else {
				fmt.Fprintf(&text, "Id: %s Name: %s  Active: %t Blocked: %t Terminated: %t\n", gid, g.Name, row["isMember"], row["isBlocked"], g.Terminated)
			}
		}
	case "listContacts":
		blocked, err := c.BlockList()
		if err != nil {
			return result{}, err
		}
		if p.has("blocked") && p.get("blocked") != "true" && p.get("blocked") != "false" {
			return result{}, errors.New("expected true or false for --blocked")
		}
		contacts, err := c.ContactDetails()
		if err != nil {
			return result{}, err
		}
		for _, x := range contacts {
			if p.has("recipient") && !slices.Contains(p["recipient"], x.Number) && !slices.Contains(p["recipient"], x.ACI) {
				continue
			}
			isBlocked := blocked.Contains(x.ACI, x.Number)
			if !p.yes("all-recipients") && (x.Hidden || (x.Name == "" && x.Number == "" && x.NickGiven == "" && x.NickFamily == "" && !isBlocked)) {
				continue
			}
			nick := strings.TrimSpace(x.NickGiven + " " + x.NickFamily)
			if p.has("blocked") && p.yes("blocked") != isBlocked || p.has("name") && p.get("name") != x.Name && p.get("name") != nick {
				continue
			}
			row := address(x.Number, x.ACI)
			row["name"], row["givenName"], row["familyName"] = x.Name, nullable(x.Given), nullable(x.Family)
			row["nickName"], row["nickGivenName"], row["nickFamilyName"] = nullable(nick), nullable(x.NickGiven), nullable(x.NickFamily)
			row["note"], row["isBlocked"], row["isHidden"], row["messageExpirationTime"] = nullable(x.Note), isBlocked, x.Hidden, x.Expiration
			row["profile"], row["color"] = nil, nil
			if p.yes("internal") {
				mode := "UNKNOWN"
				if x.HasProfileKey {
					mode = "ENABLED"
				}
				row["internal"] = object{"unidentifiedAccessMode": mode, "capabilities": []string{}, "sharesPhoneNumber": nil, "discoverableByPhonenumber": nil}
			}
			rows = append(rows, row)
			expiry := "disabled"
			if x.Expiration != 0 {
				expiry = fmt.Sprintf("%ds", x.Expiration)
			}
			fmt.Fprintf(&text, "Number: %s ACI: %s Name: %s Profile name:  Username:  Color:  Blocked: %t Message expiration: %s\n", x.Number, x.ACI, x.Name, isBlocked, expiry)
			if p.yes("detailed") {
				fmt.Fprintf(&text, "  Given name: %s Family name: %s Nick name: %s Note: %s Hidden: %t\n", x.Given, x.Family, nick, x.Note, x.Hidden)
			}
		}
	case "submitRateLimitChallenge":
		return empty(), c.SubmitRateLimitChallenge(ctx, p.get("challenge"), p.get("captcha"))
	case "getUserStatus":
		if p.has("recipient") {
			found, err := c.LookupNumbers(ctx, p["recipient"])
			if err != nil {
				return result{}, err
			}
			for _, number := range p["recipient"] {
				aci, ok := found[number]
				rows = append(rows, object{"recipient": number, "number": number, "uuid": nullable(aci), "isRegistered": ok})
				fmt.Fprintf(&text, "%s: %t\n", number, ok)
			}
		}
		for _, user := range p["username"] {
			name, id, err := c.LookupUsername(ctx, user)
			if err != nil {
				return result{}, err
			}
			rows = append(rows, object{"recipient": user, "username": nullable(name), "uuid": nullable(id), "isRegistered": id != ""})
			fmt.Fprintf(&text, "%s: %t\n", user, id != "")
		}
	case "getAvatar":
		return getAvatar(ctx, c, p)
	case "updateProfile":
		return empty(), updateProfile(ctx, c, p)
	case "updateContact":
		patch := client.ContactPatch{Given: p.optional("given-name"), Family: p.optional("family-name"), NickGiven: p.optional("nick-given-name"), NickFamily: p.optional("nick-family-name"), Note: p.optional("note")}
		if patch.Given == nil && p.has("name") {
			patch.Given = p.optional("name")
			if patch.Family == nil {
				patch.Family = new(string)
			}
		}
		var expiry *uint32
		if p.has("expiration") {
			n, err := p.integer("expiration", 0)
			if err != nil || n < 0 || n > 2147483647 {
				return result{}, errors.New("invalid expiration")
			}
			v := uint32(n)
			expiry = &v
		}
		return empty(), c.PatchContact(ctx, p.get("recipient"), patch, expiry)
	case "removeContact":
		if p.yes("hide") && p.yes("forget") {
			return result{}, errors.New("choose only one of --hide and --forget")
		}
		if p.yes("hide") {
			return empty(), c.HideContact(p.get("recipient"))
		}
		if p.yes("forget") {
			return empty(), c.ForgetContact(p.get("recipient"))
		}
		return empty(), c.RemoveContact(p.get("recipient"))
	case "sendSyncRequest":
		return empty(), c.RequestSync(ctx)
	case "sendContacts":
		return empty(), c.SendContacts(ctx)
	case "updateAccount":
		if p.has("username") && p.yes("delete-username") {
			return result{}, errors.New("choose only one username operation")
		}
		var s client.AccountSettings
		var sharing *bool
		for k, field := range map[string]**bool{"discoverable-by-number": &s.DiscoverableByPhoneNumber, "unrestricted-unidentified-sender": &s.UnrestrictedUnidentifiedAccess, "number-sharing": &sharing} {
			if p.has(k) {
				v, err := strconv.ParseBool(p.get(k))
				if err != nil {
					return result{}, err
				}
				*field = &v
			}
		}
		if p.has("device-name") {
			if err := c.UpdateDevice(ctx, c.DeviceID(), p.get("device-name")); err != nil {
				return result{}, err
			}
		}
		if sharing != nil {
			if err := c.SetProfile(ctx, "", sharing); err != nil {
				return result{}, err
			}
		}
		if s.DiscoverableByPhoneNumber != nil || s.UnrestrictedUnidentifiedAccess != nil {
			if err := c.UpdateAccountSettings(ctx, &s); err != nil {
				return result{}, err
			}
		} else if len(p) == 0 || sharing != nil {
			if err := c.UpdateAttributes(ctx); err != nil {
				return result{}, err
			}
		}
		if p.has("username") || p.yes("delete-username") {
			name, link, err := c.ChangeUsername(ctx, p.optional("username"))
			if err != nil || name == "" {
				return empty(), err
			}
			return result{object{"username": name, "usernameLink": link}, fmt.Sprintf("Your new username: %s (%s)\n", name, link)}, nil
		}
		return empty(), nil
	default:
		return send(ctx, c, cmd, p)
	}
	return result{rows, text.String()}, nil
}

func (a *app) registration(ctx context.Context, id, cmd string, p options) (result, error) {
	var totp *int
	if p.has("totp") {
		value := p.get("totp")
		if !p.has("recovery-key") || len(value) != 6 || strings.Trim(value, "0123456789") != "" {
			return result{}, errors.New("--totp requires --recovery-key and six decimal digits")
		}
		n, _ := strconv.Atoi(value)
		totp = &n
	}
	if p.has("recovery-key") {
		if p.yes("voice") || p.has("captcha") {
			return result{}, errors.New("--recovery-key cannot be combined with --voice or --captcha")
		}
		aci, err := uuid.Parse(id)
		if err != nil || aci == uuid.Nil {
			return result{}, errors.New("recovery requires an ACI account identifier")
		}
		id = aci.String()
	} else if len(id) < 8 || len(id) > 16 || id[0] != '+' || strings.Trim(id[1:], "0123456789") != "" {
		return result{}, errors.New("specify an E.164 --account")
	}
	path := filepath.Join(a.dir, id+".session")
	c := a.newClient()
	defer c.Close()
	if cmd == "register" {
		list, err := client.ListAccounts(a.dir)
		if err != nil {
			return result{}, err
		}
		for _, x := range list {
			if x.Number == id || x.ACI == id {
				if !p.yes("reregister") {
					return result{}, errors.New("account already registered, use --reregister to register again")
				}
			}
		}
		if p.has("recovery-key") {
			return empty(), c.RecoverRegistration(ctx, id, p.get("recovery-key"), totp)
		}
		if err := os.MkdirAll(a.dir, 0700); err != nil {
			return result{}, err
		}
		session, err := c.RequestRegistration(ctx, id, p.yes("voice"), p.get("captcha"))
		if err != nil {
			return result{}, err
		}
		f, err := os.CreateTemp(a.dir, "registration-*")
		if err != nil {
			return result{}, err
		}
		defer os.Remove(f.Name())
		_, err = f.WriteString(session)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return result{}, errors.Join(err, closeErr)
		}
		return empty(), os.Rename(f.Name(), path)
	}
	session, err := os.ReadFile(path)
	if err != nil {
		return result{}, fmt.Errorf("run register first: %w", err)
	}
	if err = c.VerifyRegistrationWithPIN(ctx, id, string(session), p.get("recipient"), p.get("pin")); err != nil {
		return result{}, err
	}
	return empty(), os.Remove(path)
}
