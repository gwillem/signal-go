package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	client "github.com/gwillem/signal-go"
	"github.com/gwillem/signal-go/internal/libsignal"
	"github.com/gwillem/signal-go/internal/store"
)

const testACI = "00000000-0000-4000-8000-000000000001"

func testDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "account.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	key, err := libsignal.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	raw, err := key.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if err = st.SaveAccount(&store.Account{Number: "+12025550123", ACI: testACI, DeviceID: 1, Password: "must-never-leak", ACIIdentityKeyPrivate: raw}); err != nil {
		t.Fatal(err)
	}
	return dir
}

func invoke(t *testing.T, dir, input string, args ...string) string {
	t.Helper()
	var out, stderr bytes.Buffer
	code := run(t.Context(), append([]string{"-d", dir}, args...), strings.NewReader(input), &out, &stderr)
	if code != 0 {
		t.Fatalf("%v returned %d: %s", args, code, stderr.String())
	}
	if strings.Contains(out.String(), "must-never-leak") {
		t.Fatal("credentials in output")
	}
	return out.String()
}

func TestLocalCLI(t *testing.T) {
	dir := testDir(t)
	if got := invoke(t, dir, "", "-o", "json", "listAccounts"); got != "[{\"aci\":\""+testACI+"\",\"number\":\"+12025550123\"}]\n" {
		t.Fatal(got)
	}
	invoke(t, dir, "", "-a", "+12025550123", "updateContact", testACI, "--name", "Example")
	if got := invoke(t, dir, "", "-o", "json", "listContacts"); !strings.Contains(got, "Example") {
		t.Fatal(got)
	}
	invoke(t, dir, "", "removeContact", testACI)
	if got := invoke(t, dir, "", "-o", "json", "listContacts"); got != "[]\n" {
		t.Fatal(got)
	}
	if got := invoke(t, dir, "", "-a", testACI, "-o", "json", "listGroups"); got != "[]\n" {
		t.Fatal(got)
	}
}

func TestCommandScopes(t *testing.T) {
	g, cmd, p, err := parse([]string{"-a", "+12025550123", "sendReaction", testACI, "-e", "🎉", "-a", testACI, "-t", "42", "-r"})
	if err != nil || g.get("account") != "+12025550123" || p.get("target-author") != testACI {
		t.Fatal(g, cmd, p, err)
	}
	msg, err := makeContent(cmd, p, func(s string) (string, error) { return s, nil })
	if err != nil || !msg.DataMessage.Reaction.GetRemove() || msg.DataMessage.Reaction.GetTargetSentTimestamp() != 42 || len(msg.DataMessage.Reaction.TargetAuthorAciBinary) != 16 {
		t.Fatal(msg, err)
	}
	for _, args := range [][]string{{"send", "-m", "test"}, {"send", "--invalid"}, {"link", "extra"}, {"sendReceipt", "-t", "oops"}} {
		if _, _, _, err := parse(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestRPCStdio(t *testing.T) {
	input := `{"jsonrpc":"2.0","method":"version"}
{"jsonrpc":"2.0","method":"listAccounts","id":9007199254740993}
{"jsonrpc":"2.0","method":"subscribeReceive","id":"sub"}
{"jsonrpc":"2.0","method":"unsubscribeReceive","params":{"subscription":0},"id":"end"}
{"jsonrpc":"2.0","method":"noSuchMethod","id":2}
{
[{"jsonrpc":"2.0","method":"version","id":3},{"jsonrpc":"2.0","method":"version"}]
`
	output := invoke(t, t.TempDir(), input, "jsonRpc", "--receive-mode=manual")
	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 6 {
		t.Fatal(output)
	}
	for i, part := range []string{"9007199254740993", `"result":0`, `"result":{}`, "-32601", "-32700", `[{"id":3`} {
		if !strings.Contains(lines[i], part) {
			t.Fatalf("want %s in %s", part, lines[i])
		}
	}
}

func TestRPCNamedOptions(t *testing.T) {
	p, err := rpcOptions("sendReceipt", object{"recipient": testACI, "targetTimestamps": []any{json.Number("20"), json.Number("21")}, "type": "viewed"})
	if err != nil || len(p["target-timestamp"]) != 2 {
		t.Fatal(p, err)
	}
	msg, err := makeContent("sendReceipt", p, nil)
	if err != nil || msg.GetReceiptMessage().GetType().String() != "VIEWED" {
		t.Fatal(msg, err)
	}
}

func TestHTTPAndEventReplay(t *testing.T) {
	s := &server{ctx: t.Context(), app: &app{dir: t.TempDir()}, mode: "manual", interval: time.Minute}
	srv := httptest.NewServer(s.handler())
	defer srv.Close()
	res, err := http.Post(srv.URL+"/api/v1/rpc", "application/json", strings.NewReader(`{"jsonrpc":"2.0","method":"listAccounts","id":12}`))
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || !strings.Contains(string(body), `"result":[]`) {
		t.Fatal(string(body), err)
	}
	for i := range 1002 {
		s.events.publish(object{"index": i})
	}
	if len(s.events.history) != 1000 {
		t.Fatal(len(s.events.history))
	}
	req, _ := http.NewRequestWithContext(t.Context(), "GET", srv.URL+"/api/v1/events", nil)
	req.Header.Set("Last-Event-ID", s.events.history[998].id)
	res, err = srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	scan := bufio.NewScanner(res.Body)
	for scan.Scan() {
		if strings.HasPrefix(scan.Text(), "data: ") {
			if !strings.Contains(scan.Text(), "1001") {
				t.Fatal(scan.Text())
			}
			return
		}
	}
	t.Fatal("no replay")
}

func TestSocketShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	dir := t.TempDir()
	path := filepath.Join(dir, "rpc.sock")
	done := make(chan error, 1)
	go func() {
		done <- (&app{dir: dir}).serve(ctx, "daemon", options{"socket": {path}, "receive-mode": {"manual"}}, nil, io.Discard, io.Discard, false)
	}()
	var conn net.Conn
	for ctx.Err() == nil {
		var err error
		conn, err = net.Dial("unix", path)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("socket unavailable")
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	fmt.Fprintln(conn, `{"jsonrpc":"2.0","method":"version","id":"x"}`)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, version) {
		t.Fatal(line, err)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown blocked")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("socket left behind")
	}
}

func TestUTF16Ranges(t *testing.T) {
	p := options{"message": {"😀X"}, "mention": {"2:1:" + testACI}, "text-style": {"0:2:BOLD"}, "quote-author": {testACI}, "quote-timestamp": {"23"}, "quote-message": {"ok"}, "quote-text-style": {"0:2:ITALIC"}}
	resolve := func(s string) (string, error) { return s, nil }
	m, err := makeContent("send", p, resolve)
	if err != nil {
		t.Fatal(err)
	}
	dm := m.DataMessage
	if len(dm.BodyRanges) != 2 || len(dm.BodyRanges[0].GetMentionAciBinary()) != 16 || dm.BodyRanges[1].GetStyle().String() != "BOLD" || dm.GetRequiredProtocolVersion() != 6 || dm.Quote.BodyRanges[0].GetStyle().String() != "ITALIC" {
		t.Fatal(dm)
	}
	for _, bad := range []string{"0:1:BOLD", "1:2:BOLD", "2:2:BOLD", "0:2:BAD", "4294967295:2:BOLD"} {
		p["text-style"] = []string{bad}
		if _, err := makeContent("send", p, resolve); err == nil {
			t.Error(bad)
		}
	}
}

func TestVerifyStoredIdentity(t *testing.T) {
	dir := testDir(t)
	const peer = "00000000-0000-4000-8000-000000000002"
	st, err := store.Open(filepath.Join(dir, "account.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetTrustPolicy("never")
	addr, err := libsignal.NewAddress(peer, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer addr.Destroy()
	createKey := func() *libsignal.PublicKey {
		key, err := libsignal.GeneratePrivateKey()
		if err != nil {
			t.Fatal(err)
		}
		defer key.Destroy()
		pub, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pub.Destroy)
		return pub
	}
	pub := createKey()
	if trusted, err := st.IsTrustedIdentity(addr, pub, 0); err != nil || trusted {
		t.Fatalf("unverified identity %t %v", trusted, err)
	}
	read := func() object {
		var ids []object
		data := invoke(t, dir, "", "-o", "json", "listIdentities", "-n", peer)
		if err := json.Unmarshal([]byte(data), &ids); err != nil || len(ids) != 1 {
			t.Fatal(data, err)
		}
		return ids[0]
	}
	identity := read()
	code := identity["safetyNumber"].(string)
	if identity["trustLevel"] != "UNTRUSTED" || len(code) != 71 {
		t.Fatal(identity)
	}
	if run(t.Context(), []string{"-d", dir, "trust", peer, "-v", strings.Repeat("9", 60)}, nil, io.Discard, io.Discard) == 0 {
		t.Fatal("accepted wrong code")
	}
	// Exercise the real CLI handler with a local, unavailable pre-key server.
	// An undeliverable sync must not undo the local verification.
	server := httptest.NewServer(http.NotFoundHandler())
	defer server.Close()
	a := &app{dir: dir, proxy: client.WithAPIURL(server.URL)}
	defer a.close()
	trust := func(args ...string) {
		t.Helper()
		_, cmd, params, err := parse(append([]string{"trust", peer}, args...))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.execute(t.Context(), "", cmd, params); err != nil {
			t.Fatal(err)
		}
	}
	trust("-v", code)
	raw, err := pub.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = st.SaveIdentityKey(addr, raw); err != nil {
		t.Fatal(err)
	}
	if read()["trustLevel"] != "TRUSTED_VERIFIED" {
		t.Fatal("lost verification on resave")
	}
	next := createKey()
	if ok, err := st.IsTrustedIdentity(addr, next, 1); err != nil || ok {
		t.Fatal(ok, err)
	}
	if read()["trustLevel"] != "TRUSTED_VERIFIED" {
		t.Fatal("incoming key replaced verified identity")
	}
	if ok, err := st.IsTrustedIdentity(addr, next, 0); err != nil || ok {
		t.Fatal(ok, err)
	}
	if err := st.TrustIdentity(peer, raw, true); err == nil {
		t.Fatal("verified stale key")
	}
	if read()["trustLevel"] != "UNTRUSTED" {
		t.Fatal("trusted replacement")
	}
	trust("-a")
	if ok, err := st.IsTrustedIdentity(addr, next, 0); err != nil || !ok {
		t.Fatal(ok, err)
	}
}

func TestDeleteLocalAccountGuard(t *testing.T) {
	dir := testDir(t)
	a := &app{dir: dir}
	defer a.close()
	acc, err := a.open(testACI)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(acc.attachmentDir(), 0700); err != nil {
		t.Fatal(err)
	}
	file := acc.attachmentPath("id")
	if err = os.WriteFile(file, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other")
	if err = os.WriteFile(other, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = a.execute(t.Context(), testACI, "deleteLocalAccountData", options{}); err == nil {
		t.Fatal("deleted registered account")
	}
	force := options{"ignore-registered": {"true"}}
	acc.receivers = 1
	if _, err = a.execute(t.Context(), testACI, "deleteLocalAccountData", force); err == nil {
		t.Fatal("deleted active database")
	}
	acc.receivers = 0
	if _, err = a.execute(t.Context(), testACI, "deleteLocalAccountData", force); err != nil {
		t.Fatal(err)
	}
	if _, err = os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("attachment retained")
	}
	if _, err = os.Stat(other); err != nil {
		t.Fatal(err)
	}
	if _, err = a.open(testACI); err == nil {
		t.Fatal("still open")
	}
}

func TestDeviceIDValidation(t *testing.T) {
	dir := testDir(t)
	for _, args := range [][]string{{"removeDevice", "-d", "1"}, {"updateDevice", "-d", "-1", "-n", "test"}, {"updateDevice", "-d", "1"}} {
		if run(t.Context(), append([]string{"-d", dir}, args...), nil, io.Discard, io.Discard) == 0 {
			t.Fatal(args)
		}
	}
}

func TestManualAccountScope(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // Exercise worker ownership without opening a network connection.
	s := server{ctx: ctx, app: &app{dir: testDir(t)}, mode: "manual", stderr: io.Discard}
	defer s.app.close()
	peer := rpcPeer{server: &s, subscriptions: map[int]string{}}
	for _, selector := range []string{testACI, "+12025550123"} {
		resp := peer.call(ctx, object{"jsonrpc": "2.0", "id": "req", "method": "subscribeReceive", "params": object{"account": selector}})
		if resp["error"] != nil {
			t.Fatal(resp)
		}
	}
	if len(s.workers) != 1 || s.allReceivers != 0 || peer.subscriptions[0] != peer.subscriptions[1] || peer.subscriptions[0] != "+12025550123" {
		t.Fatal("mismatched subscription scope")
	}
	for i := range 2 {
		resp := peer.call(ctx, object{"jsonrpc": "2.0", "id": "req", "method": "unsubscribeReceive", "params": object{"subscription": i}})
		if resp["error"] != nil || len(s.workers) != 1-i {
			t.Fatal(resp)
		}
	}
}

func TestContactPatch(t *testing.T) {
	dir := testDir(t)
	invoke(t, dir, "", "updateContact", testACI, "--given-name", "Mary Jane", "--family-name", "Smith", "--nick-given-name", "MJ", "--note", "hidden")
	invoke(t, dir, "", "updateContact", testACI, "--family-name", "Jones", "--note", "")
	list := func(extra ...string) string {
		return invoke(t, dir, "", append([]string{"-o", "json", "listContacts"}, extra...)...)
	}
	if got := list("--internal", "--blocked", "false"); !strings.Contains(got, "Mary Jane Jones") || !strings.Contains(got, `"nickName":"MJ"`) || !strings.Contains(got, `"note":null`) || !strings.Contains(got, `"internal":`) {
		t.Fatal(got)
	}
	invoke(t, dir, "", "removeContact", testACI, "--hide")
	if got := list(); got != "[]\n" {
		t.Fatal(got)
	}
	if got := list("-a"); !strings.Contains(got, `"isHidden":true`) {
		t.Fatal(got)
	}
	invoke(t, dir, "", "removeContact", testACI, "--forget")
	if got := list("-a"); got != "[]\n" {
		t.Fatal(got)
	}
}

func TestGlobalAccountAndScrubbedLog(t *testing.T) {
	dir := testDir(t)
	path := filepath.Join(dir, "client.log")
	invoke(t, dir, "", "-u", "+12025550123", "--disable-send-log", "--log-file", path, "--scrub-log", "listContacts")
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 || bytes.Contains(data, []byte(testACI)) || bytes.Contains(data, []byte(dir)) {
		t.Fatal("sensitive log", err)
	}
	var out bytes.Buffer
	src := []byte("sync from " + testACI + " +12025550123 name=Hidden\n")
	n, err := (scrubWriter{&out}).Write(src)
	if n != len(src) || err != nil || out.String() != "sync from [redacted] [redacted] [redacted]\n" {
		t.Fatal(n, out.String(), err)
	}
	if g, _, p, err := parse([]string{"--username", "+12025550123", "send", "-u", "hello.45", "-m", "test"}); err != nil || g.get("account") != "+12025550123" || p.get("username") != "hello.45" {
		t.Fatal(g, p, err)
	}
}

func TestStagingAccountIsolation(t *testing.T) {
	dir := testDir(t)
	if got := invoke(t, dir, "", "--service-environment", "staging", "-o", "json", "listAccounts"); got != "[]\n" {
		t.Fatal("live account exposed in staging")
	}
}
