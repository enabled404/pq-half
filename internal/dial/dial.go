// Package dial establishes TCP connections for pq-half probes.
//
// It honours the standard HTTPS_PROXY / https_proxy environment (and
// NO_PROXY) via an HTTP CONNECT tunnel. A CONNECT tunnel is
// byte-transparent only when the proxy relays the TCP stream verbatim.
// An intercepting proxy terminates TLS itself, and then the negotiated
// group, certificate chain and KEXINIT lists the prober observes are
// the proxy's, not the target's. Loopback targets always dial direct.
// The proxy host (never credentials) is exposed via ProxyFor so scan
// results can record that a tunnel was used.
package dial

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"
)

// ProxyFor returns the proxy host:port that would be used for host, or ""
// when the connection would go direct (no proxy configured, host matches
// NO_PROXY, or host is loopback). The returned value never contains
// credentials.
func ProxyFor(host string) string {
	if isLoopback(host) {
		return ""
	}
	u := proxyURL()
	if u == nil {
		return ""
	}
	if noProxyMatch(host, os.Getenv("NO_PROXY")) {
		return ""
	}
	return u.Host
}

// DialContext dials network/address, tunnelling through the configured
// HTTP proxy with CONNECT when ProxyFor says so. timeout bounds the
// whole establishment (direct dial or proxy dial + CONNECT exchange).
func DialContext(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("dial: bad address %q: %w", address, err)
	}
	if ProxyFor(host) == "" {
		var d net.Dialer
		dctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		return d.DialContext(dctx, network, address)
	}
	return dialViaProxy(ctx, network, address, timeout)
}

func dialViaProxy(ctx context.Context, network, address string, timeout time.Duration) (net.Conn, error) {
	u := proxyURL()
	if u == nil {
		return nil, fmt.Errorf("dial: proxy configured but unparsable")
	}
	proxyAddr := u.Host
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		proxyAddr = net.JoinHostPort(proxyAddr, "80")
	}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, network, proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial: proxy %s: %w", u.Host, err)
	}
	// The CONNECT exchange is bounded by the same deadline; the caller
	// sets its own deadline on the returned connection afterwards.
	_ = conn.SetDeadline(time.Now().Add(timeout))
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", address, address)
	if u.User != nil {
		pw, _ := u.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pw))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		conn.Close()
		return nil, fmt.Errorf("dial: CONNECT write to %s: %w", u.Host, err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("dial: CONNECT read from %s: %w", u.Host, err)
	}
	if !strings.Contains(status, " 200 ") && !strings.HasPrefix(strings.TrimSpace(status), "HTTP/1.1 200") && !strings.HasPrefix(strings.TrimSpace(status), "HTTP/1.0 200") {
		conn.Close()
		return nil, fmt.Errorf("dial: CONNECT to %s via %s refused: %s", address, u.Host, strings.TrimSpace(status))
	}
	// Consume response headers (capped) up to the blank line.
	for i := 0; i < 64; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("dial: CONNECT headers from %s: %w", u.Host, err)
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	_ = conn.SetDeadline(time.Time{})
	// Any bytes the bufio reader already buffered past the headers
	// belong to the tunnel; they must not be lost. In practice a CONNECT
	// response carries no body, but guard anyway.
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// bufferedConn replays bytes already read from the underlying connection
// before delegating further reads to it.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) {
	return c.r.Read(b)
}

func proxyURL() *url.URL {
	for _, key := range []string{"HTTPS_PROXY", "https_proxy"} {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		return u
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// noProxyMatch reports whether host matches a NO_PROXY entry. Entries
// are comma-separated; each may be a bare host, a ".domain" suffix, a
// "host:port" pair, or "*".
func noProxyMatch(host, noProxy string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	for _, entry := range strings.Split(noProxy, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		entry, _, _ = strings.Cut(entry, ":")
		if entry == "*" || entry == host {
			return true
		}
		if strings.HasPrefix(entry, ".") && strings.HasSuffix(host, entry) {
			return true
		}
	}
	return false
}
