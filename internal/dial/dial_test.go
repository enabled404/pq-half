package dial

import (
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeProxy is a minimal HTTP CONNECT proxy for tests: it records the
// request, answers 200, then echoes bytes.
type fakeProxy struct {
	t        *testing.T
	ln       net.Listener
	request  string
	accepted chan struct{}
}

func startFakeProxy(t *testing.T) *fakeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	p := &fakeProxy{t: t, ln: ln, accepted: make(chan struct{}, 16)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.handle(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return p
}

func (p *fakeProxy) handle(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		return
	}
	p.request = string(buf[:n])
	if !strings.HasPrefix(p.request, "CONNECT ") {
		fmt.Fprintf(c, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
		return
	}
	fmt.Fprintf(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	p.accepted <- struct{}{}
	// Echo everything after the CONNECT exchange.
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		if err != nil {
			return
		}
		if _, err := c.Write(tmp[:n]); err != nil {
			return
		}
	}
}

func TestDialDirectNoProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	conn, err := DialContext(context.Background(), "tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("DialContext direct: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
	if got := ProxyFor("127.0.0.1"); got != "" {
		t.Fatalf("ProxyFor(127.0.0.1) = %q, want empty", got)
	}
}

func TestDialViaCONNECTProxy(t *testing.T) {
	proxy := startFakeProxy(t)
	t.Setenv("HTTPS_PROXY", "http://user:secret@"+proxy.ln.Addr().String())
	t.Setenv("https_proxy", "")
	t.Setenv("NO_PROXY", "")
	if got := ProxyFor("example.com"); got != proxy.ln.Addr().String() {
		t.Fatalf("ProxyFor(example.com) = %q, want %q", got, proxy.ln.Addr().String())
	}
	conn, err := DialContext(context.Background(), "tcp", "example.com:443", 5*time.Second)
	if err != nil {
		t.Fatalf("DialContext via proxy: %v", err)
	}
	defer conn.Close()
	select {
	case <-proxy.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("proxy never accepted the CONNECT")
	}
	if !strings.HasPrefix(proxy.request, "CONNECT example.com:443 HTTP/1.1\r\n") {
		t.Fatalf("CONNECT request = %q", proxy.request)
	}
	if !strings.Contains(proxy.request, "Proxy-Authorization: Basic ") {
		t.Fatalf("CONNECT request missing Proxy-Authorization: %q", proxy.request)
	}
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read through tunnel: %v", err)
	}
	if string(buf) != "hello" {
		t.Fatalf("echo = %q, want hello", buf)
	}
}

func TestDialCONNECTRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 4096)
		_, _ = c.Read(buf)
		fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	}()
	t.Setenv("HTTPS_PROXY", "http://"+ln.Addr().String())
	t.Setenv("NO_PROXY", "")
	_, err = DialContext(context.Background(), "tcp", "example.com:443", 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("DialContext = %v, want 403 refusal", err)
	}
}

func TestDialNoProxyBypass(t *testing.T) {
	// A dead proxy plus NO_PROXY for the target must still dial direct.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "127.0.0.1")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(c, c)
	}()
	conn, err := DialContext(context.Background(), "tcp", ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatalf("DialContext with NO_PROXY bypass: %v", err)
	}
	conn.Close()
	if got := ProxyFor("127.0.0.1"); got != "" {
		t.Fatalf("ProxyFor(127.0.0.1) with NO_PROXY = %q, want empty", got)
	}
	if got := ProxyFor("example.com"); got != "127.0.0.1:1" {
		t.Fatalf("ProxyFor(example.com) = %q, want 127.0.0.1:1", got)
	}
}

func TestNoProxyMatch(t *testing.T) {
	cases := []struct {
		host, noProxy string
		want          bool
	}{
		{"example.com", "example.com", true},
		{"example.com", ".example.com", false},
		{"sub.example.com", ".example.com", true},
		{"example.com", "*", true},
		{"example.com", "other.com, example.com", true},
		{"example.com", "example.com:443", true},
		{"example.com", "", false},
	}
	for _, c := range cases {
		if got := noProxyMatch(c.host, c.noProxy); got != c.want {
			t.Errorf("noProxyMatch(%q, %q) = %v, want %v", c.host, c.noProxy, got, c.want)
		}
	}
}
