package signalservice

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLookupUsernameAndSubmitCaptcha(t *testing.T) {
	const aci = "4af61901-fc22-40f7-96f6-c45e67669312"
	var logs bytes.Buffer
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case "GET":
			if r.Header.Get("Authorization") != "" || !strings.HasPrefix(r.URL.Path, "/v1/accounts/username_hash/") || len(strings.TrimPrefix(r.URL.Path, "/v1/accounts/username_hash/")) != 43 {
				t.Errorf("unexpected username request")
			}
			fmt.Fprintf(w, `{"uuid":%q}`, aci)
		case "PUT":
			var body map[string]string
			user, pass, ok := r.BasicAuth()
			if json.NewDecoder(r.Body).Decode(&body) != nil || r.URL.Path != "/v1/challenge" || !ok || user != "account" || pass != "pass" || body["type"] != "captcha" || body["token"] != "token" || body["captcha"] != "solved" {
				t.Errorf("bad submission")
			}
		default:
			t.Errorf("unexpected method")
		}
	}))
	defer h.Close()
	s := Service{transport: NewTransport(h.URL, nil, log.New(&logs, "", 0)), auth: BasicAuth{Username: "account", Password: "pass"}}
	name, id, err := s.LookupUsername(t.Context(), "u:example.42")
	if err != nil || name != "example.42" || id != aci {
		t.Fatal(name, id, err)
	}
	for _, value := range []string{"example.42\x00bad", "https://signal.me/#eu/invalid", "invalid"} {
		if _, _, err = s.LookupUsername(t.Context(), value); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
	if err = s.SubmitRateLimitChallenge(t.Context(), "token", "signalcaptcha://solved"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "username_hash/") || strings.Contains(logs.String(), "solved") {
		t.Fatal("sensitive values in logs")
	}
}
