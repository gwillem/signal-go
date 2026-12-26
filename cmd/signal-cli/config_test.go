package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigPrecedence(t *testing.T) {
	dir := t.TempDir()
	system, user := filepath.Join(dir, "system"), filepath.Join(dir, "user")
	if err := os.WriteFile(system, []byte(`{"output":"plain-text","dataDir":"unused","verbose":2,"scrubLog":true,"disableSendLog":true,"account":"a"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"output":"JSON","scrubLog":false,"trustNewIdentities":"ON_FIRST_USE","account":null}`), 0600); err != nil {
		t.Fatal(err)
	}
	g := options{"config": {dir}}
	if err := applyConfig(g, []string{system, user}); err != nil {
		t.Fatal(err)
	}
	if g.has("account") || g.has("data-dir") || g.get("output") != "json" || !g.yes("verbose") || g.yes("scrub-log") || !g.yes("disable-send-log") || g.get("trust-new-identities") != "on-first-use" {
		t.Fatal(g)
	}
	t.Setenv("SIGNAL_CLI_CONFIG", user)
	if got := invoke(t, dir, "", "listAccounts"); got != "[]\n" {
		t.Fatal(got)
	}
	if got := invoke(t, dir, "", "-o", "plain-text", "listAccounts"); got != "" {
		t.Fatal(got)
	}
	if err := os.WriteFile(user, []byte(`{"tlsProxy":42}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := applyConfig(options{}, []string{user}); err == nil {
		t.Fatal("invalid option type")
	}
}
