package libsignal

import (
	"strings"
	"testing"
)

func TestUsernameCandidatesAndLinks(t *testing.T) {
	for _, input := range []string{"ExampleName", "ExampleName.42"} {
		names, err := usernameCandidates(input)
		if err != nil || len(names) < 1 || len(names) > 20 {
			t.Fatal(names, err)
		}
		for _, n := range names {
			if !strings.HasPrefix(n, "ExampleName.") || input != "ExampleName" && n != input {
				t.Fatal(n)
			}
			if hash, err := UsernameHash(n); err != nil || len(hash) != 32 {
				t.Fatal(err)
			}
			entropy, data, err := usernameLink(n)
			if err != nil {
				t.Fatal(err)
			}
			got, err := DecryptUsernameLink(entropy, data)
			if err != nil || got != n {
				t.Fatal(got, err)
			}
		}
	}
	for _, n := range []string{"", "x", "abc\x00.99"} {
		if _, err := usernameCandidates(n); err == nil {
			t.Fatal(n)
		}
	}
}
