package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// Both the command line and RPC decoder use the same per-command option definitions.
// A trailing ? denotes a switch, + a list, and * an optional listener address.
const targets = "group-id:g+ note-to-self? notify-self?"
const receiveOpts = "ignore-attachments? ignore-stories? ignore-avatars? ignore-stickers? send-read-receipts?"
const globals = "account:a data-dir:d config:c output:o verbose:v? log-file scrub-log? disable-send-log? tls-proxy service-environment trust-new-identities version? help:h?"

var commands = map[string]string{
	"startChangeNumber":          "voice:v? captcha",
	"finishChangeNumber":         "verification-code:v pin:p",
	"getAvatar":                  "contact:c profile:p group-id:g",
	"uploadStickerPack":          "",
	"addStickerPack":             "uri+",
	"getSticker":                 "pack-id sticker-id",
	"listStickerPacks":           "",
	"joinGroup":                  "uri",
	"updateGroup":                "group-id:g name:n description:d avatar:a member:m+ remove-member:r+ admin+ remove-admin+ ban+ unban+ reset-link? link set-permission-add-member set-permission-edit-details set-permission-send-messages expiration:e member-label-emoji member-label",
	"quitGroup":                  "group-id:g admin+ delete?",
	"terminateGroup":             "group-id:g",
	"unregister":                 "delete-account?",
	"deleteLocalAccountData":     "ignore-registered?",
	"setPin":                     "",
	"removePin":                  "",
	"addDevice":                  "uri",
	"removeDevice":               "device-id:d",
	"updateDevice":               "device-id:d device-name:n",
	"block":                      "group-id:g+",
	"unblock":                    "group-id:g+",
	"updateConfiguration":        "read-receipts unidentified-delivery-indicators typing-indicators link-previews",
	"listIdentities":             "number:n",
	"trust":                      "trust-all-known-keys:a? verified-safety-number:v verified-fingerprint",
	"getAttachment":              "id recipient group-id:g",
	"version":                    "",
	"listAccounts":               "",
	"listDevices":                "",
	"link":                       "name:n",
	"register":                   "voice:v? captcha reregister? recovery-key totp",
	"verify":                     "pin:p",
	"updateAccount":              "username:u delete-username? device-name:n discoverable-by-number unrestricted-unidentified-sender number-sharing",
	"updateProfile":              "name given-name family-name about about-emoji mobile-coin-address avatar remove-avatar?",
	"updateContact":              "name:n given-name family-name nick-given-name nick-family-name note expiration:e",
	"removeContact":              "hide? forget?",
	"listContacts":               "name detailed? all-recipients:a? blocked internal?",
	"listGroups":                 "group-id:g+ detailed:d?",
	"getUserStatus":              "username:u+",
	"submitRateLimitChallenge":   "challenge captcha",
	"sendSyncRequest":            "",
	"sendContacts":               "",
	"send":                       targets + " username:u+ attachment:a+ sticker view-once? message:m message-from-stdin? mention+ text-style+ quote-mention+ quote-text-style+ timestamp edit-timestamp no-urgent? quote-timestamp quote-author quote-message preview-url preview-title preview-description attachment-blurhash+ attachment-dimensions+ end-session:e? preview-image quote-attachment+ quote-group-id story-author story-timestamp voice-note?",
	"sendReaction":               targets + " emoji:e target-author:a target-timestamp:t remove:r? username:u+ story?",
	"sendStory":                  "attachment:a group-id:g no-replies?",
	"sendTyping":                 "group-id:g stop:s?",
	"sendReceipt":                "target-timestamp:t+ type username:u+",
	"remoteDelete":               "group-id:g+ target-timestamp:t username:u+ note-to-self?",
	"sendPollCreate":             targets + " question:q option:o+ no-multi? username:u+",
	"sendPollVote":               targets + " poll-author poll-timestamp option:o+ vote-count username:u+",
	"sendPollTerminate":          targets + " poll-timestamp username:u+",
	"sendPinMessage":             targets + " target-author:a target-timestamp:t pin-duration:d username:u+ story?",
	"sendUnpinMessage":           targets + " target-author:a target-timestamp:t username:u+ story?",
	"sendAdminDelete":            "group-id:g target-author:a target-timestamp:t story? notify-self?",
	"sendMessageRequestResponse": "group-id:g+ type username:u+",
	"sendPaymentNotification":    "receipt note",
	"receive":                    receiveOpts + " timeout:t max-messages",
	"daemon":                     receiveOpts + " socket* tcp* http* receive-mode no-receive-stdout? sse-keepalive-interval",
	"jsonRpc":                    receiveOpts + " receive-mode",
}

type options map[string][]string

func (o options) get(key string) string {
	if len(o[key]) > 0 {
		return o[key][0]
	}
	return ""
}
func (o options) has(k string) bool { return len(o[k]) > 0 }
func (o options) yes(k string) bool { return o.get(k) == "true" }
func (o options) integer(k string, def int64) (int64, error) {
	if !o.has(k) {
		return def, nil
	}
	n, err := strconv.ParseInt(o.get(k), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid --%s", k)
	}
	return n, nil
}

type option struct {
	name string
	kind byte
}

func schema(spec string) map[string]option {
	out := map[string]option{}
	for _, f := range strings.Fields(spec) {
		kind := byte('=')
		if strings.ContainsRune("?+*", rune(f[len(f)-1])) {
			kind = f[len(f)-1]
			f = f[:len(f)-1]
		}
		name, short, _ := strings.Cut(f, ":")
		def := option{name, kind}
		out["--"+name] = def
		if short != "" {
			out["-"+short] = def
		}
	}
	for alias, canonical := range map[string]string{"--deviceId": "--device-id", "--endsession": "--end-session", "--group": "--group-id", "--mobilecoin-address": "--mobile-coin-address"} {
		if def, ok := out[canonical]; ok {
			out[alias] = def
		}
	}
	if spec == globals {
		out["-u"] = out["--account"]
		out["--username"] = out["--account"]
	}
	return out
}
func isFlag(v string) bool { return len(v) > 1 && v[0] == '-' && !unicode.IsDigit(rune(v[1])) }

func parse(args []string) (options, string, options, error) {
	global, p := options{}, options{}
	current := global
	specs := schema(globals)
	cmd := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			p["recipient"] = append(p["recipient"], args[i+1:]...)
			break
		}
		if !isFlag(arg) {
			if cmd == "" {
				cmd = arg
				spec, found := commands[cmd]
				if !found {
					return nil, "", nil, fmt.Errorf("unknown command %q", cmd)
				}
				current = p
				specs = schema(spec + " help:h?")
				continue
			}
			p["recipient"] = append(p["recipient"], arg)
			continue
		}
		name, value, set := strings.Cut(arg, "=")
		if cmd == "" && (name == "-vv" || name == "-vvv") {
			name = "-v"
		}
		def, ok := specs[name]
		if !ok {
			return nil, "", nil, fmt.Errorf("unknown option %s", name)
		}
		if def.kind == '?' {
			if set {
				return nil, "", nil, fmt.Errorf("%s takes no value", name)
			}
			current[def.name] = []string{"true"}
			continue
		}
		if !set {
			if i+1 < len(args) && !isFlag(args[i+1]) {
				i++
				value = args[i]
			} else if def.kind != '*' {
				return nil, "", nil, fmt.Errorf("missing value for %s", name)
			}
		}
		if def.kind == '+' {
			current[def.name] = append(current[def.name], value)
			for !set && i+1 < len(args) && !isFlag(args[i+1]) {
				i++
				current[def.name] = append(current[def.name], args[i])
			}
		} else {
			current[def.name] = []string{value}
		}
	}
	if global.yes("version") {
		cmd = "version"
	}
	if global.yes("help") || p.yes("help") {
		return global, cmd, p, nil
	}
	if cmd == "" {
		return nil, "", nil, fmt.Errorf("command required")
	}
	if err := validateArgs(cmd, p); err != nil {
		return nil, "", nil, err
	}
	return global, cmd, p, nil
}

func validateArgs(cmd string, p options) error {
	n := len(p["recipient"])
	switch cmd {
	case "startChangeNumber", "finishChangeNumber", "setPin", "uploadStickerPack", "trust", "verify", "updateContact", "removeContact",
		"sendPaymentNotification":
		if n != 1 {
			return fmt.Errorf("%s needs exactly one argument", cmd)
		}
	case "sendReceipt":
		if n+len(p["username"]) != 1 {
			return fmt.Errorf("sendReceipt needs one recipient")
		}
	case "getAttachment":
		if n > 1 {
			return fmt.Errorf("expected a single recipient")
		}
	case "listContacts":
	case "getUserStatus":
		if n == 0 && !p.has("username") {
			return fmt.Errorf("specify recipients")
		}
	case "block", "unblock", "send", "remoteDelete", "sendReaction", "sendTyping", "sendPollCreate", "sendPollVote", "sendPollTerminate", "sendPinMessage", "sendUnpinMessage", "sendAdminDelete",
		"sendMessageRequestResponse":
		if n == 0 && !p.has("username") && !p.has("group-id") && !p.yes("note-to-self") {
			return fmt.Errorf("missing recipient or group")
		}
		if cmd == "sendAdminDelete" && (n != 0 || !p.has("group-id")) {
			return fmt.Errorf("admin delete requires a group")
		}
	default:
		if n > 0 {
			return fmt.Errorf("unexpected argument for %s", cmd)
		}
	}
	return nil
}

func usage(cmd string) string {
	spec := globals
	if cmd != "" {
		spec = commands[cmd]
	}
	var names []string
	for k := range schema(spec) {
		names = append(names, k)
	}
	sort.Strings(names)
	if cmd != "" {
		return "usage: signal-cli [options] " + cmd + " [arguments]\nOptions: " + strings.Join(names, " ")
	}
	var list []string
	for name := range commands {
		list = append(list, name)
	}
	sort.Strings(list)
	return "usage: signal-cli [options] command [arguments]\nOptions: " + strings.Join(names, " ") + "\nCommands: " + strings.Join(list, " ")
}
