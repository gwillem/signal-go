package signal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type tlsProxy struct {
	host  string
	port  uint16
	roots *x509.CertPool
}

// WithTLSProxy accepts HOST, HOST:PORT or a Signal proxy share link.
// Both the Go and libsignal transports use the proxy for this client.
func WithTLSProxy(value string) (Option, error) {
	const prefix = "https://signal.tube/#"
	raw := strings.TrimPrefix(value, prefix)
	bad := errors.New("invalid Signal TLS proxy address")
	if raw == "" || strings.ContainsAny(raw, "/?#@%\x00") || strings.HasSuffix(raw, ":") {
		return nil, bad
	}
	u, err := url.Parse("https://" + raw)
	if err != nil || u.Hostname() == "" || u.Path != "" || strings.Count(raw, ":") > 1 && !strings.HasPrefix(raw, "[") {
		return nil, bad
	}
	port := uint64(443)
	if u.Port() != "" {
		port, err = strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return nil, bad
		}
	}
	proxy := &tlsProxy{host: u.Hostname(), port: uint16(port)}
	return func(c *Client) { c.tlsProxy = proxy }, nil
}

// Dial the outer TLS connection with system roots and the proxy hostname.
// net/http performs a second, independent handshake to the Signal host
// with Signal's CA. The original host never needs local DNS resolution.
func (p *tlsProxy) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 30 * time.Second}, Config: &tls.Config{RootCAs: p.roots, ServerName: p.host, MinVersion: tls.VersionTLS12}}
	return d.DialContext(ctx, network, net.JoinHostPort(p.host, strconv.Itoa(int(p.port))))
}
