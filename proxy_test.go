package signal

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSignalProxy(t *testing.T) {
	for _, arg := range []string{"proxy.example", "proxy.example:1234", "https://signal.tube/#proxy.example:1234"} {
		opt, err := WithTLSProxy(arg)
		if err != nil {
			t.Fatal(err)
		}
		c := NewClient(opt)
		if c.tlsProxy.host != "proxy.example" || c.httpTransport.DialContext == nil || c.httpTransport.TLSClientConfig.RootCAs == nil {
			t.Fatal("missing proxy")
		}
		if err := c.ensureCDSI(); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, arg := range []string{"", "host:", "host:0", "host:99999", "https://example.test", "a/b", "user@host", "host\x00"} {
		if _, err := WithTLSProxy(arg); err == nil {
			t.Fatal(arg)
		}
	}
}

func TestNestedTLSProxy(t *testing.T) {
	// Reuse the Go test certificate, valid for 127.0.0.1 and example.com.
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	roots := cert.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	l, err := tls.Listen("tcp", "127.0.0.1:0", cert.TLS)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	done := make(chan error, 1)
	go func() {
		outer, err := l.Accept()
		if err != nil {
			done <- err
			return
		}
		defer outer.Close()
		outer.SetDeadline(time.Now().Add(5 * time.Second))
		inner := tls.Server(outer, cert.TLS)
		req, err := http.ReadRequest(bufio.NewReader(inner))
		if err == nil && req.Host != "example.com" {
			err = fmt.Errorf("wrong destination %q", req.Host)
		}
		if err == nil {
			_, err = io.WriteString(inner, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		}
		done <- err
	}()
	opt, err := WithTLSProxy(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(opt, WithTLSConfig(&tls.Config{RootCAs: roots}))
	defer c.Close()
	c.tlsProxy.roots = roots
	h := http.Client{Transport: c.httpTransport, Timeout: 5 * time.Second}
	response, err := h.Get("https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil || string(data) != "ok" {
		t.Fatal(string(data), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
