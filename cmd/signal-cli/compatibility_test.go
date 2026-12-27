package main

import (
	"os"
	"strings"
	"testing"
)

// Derived from signal-cli v0.14.11's man page command headings and Java
// addArgument calls. This checks spellings and dispatch to help, not behavior.
func TestCommandSurface(t *testing.T) {
	data, err := os.ReadFile("testdata/options-v0.14.11.txt")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		cmd := fields[0]
		if _, ok := commands[cmd]; !ok || seen[cmd] {
			t.Errorf("missing or duplicate command %q", cmd)
			continue
		}
		seen[cmd] = true
		if _, _, _, err := parse([]string{cmd, "--help"}); err != nil {
			t.Error(cmd, err)
		}
		schema := schema(commands[cmd])
		for _, flag := range fields[1:] {
			if _, ok := schema[flag]; !ok {
				t.Errorf("%s missing %s", cmd, flag)
			}
		}
	}
	if len(seen) != 57 || len(seen) != len(commands) {
		t.Fatal(len(seen), len(commands))
	}
}

func TestRecoveryOptionValidation(t *testing.T) {
	a := app{dir: t.TempDir()}
	for _, p := range []options{
		{"totp": {"123456"}}, {"recovery-key": {"bad"}, "totp": {"01234x"}},
		{"recovery-key": {"bad"}, "captcha": {"captcha"}}, {"recovery-key": {"bad"}, "voice": {"true"}},
	} {
		if _, err := a.registration(t.Context(), testACI, "register", p); err == nil || strings.Contains(err.Error(), "bad") {
			t.Fatal("invalid recovery options")
		}
	}
}
