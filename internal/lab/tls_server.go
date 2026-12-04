package lab

import (
	"crypto/tls"
	"io"
	"net"
	"sync"
	"time"
)

// TLSServer is a lab TLS server on 127.0.0.1 with an ephemeral port. It
// serves one certificate with an explicit curve-preference list and
// minimum TLS version, and never requests a client certificate. It
// completes (or fails) handshakes and then closes the connection; it
// serves no application data, because the prober only needs the
// handshake transcript and the certificate chain.
type TLSServer struct {
	Addr string
	Port int

	ln    net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	done  chan struct{}
}

// StartTLSServer starts a lab TLS server presenting cert, offering curves
// in preference order, and requiring at least minVersion. Pass
// tls.VersionTLS12 to allow a TLS 1.2 (classical-only) path, or
// tls.VersionTLS13 to forbid it.
func StartTLSServer(cert tls.Certificate, curves []tls.CurveID, minVersion uint16) (*TLSServer, error) {
	return startTLSServer(&tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: curves,
		MinVersion:       minVersion,
	})
}

// StartPreferClassicalTLSServer starts a lab TLS server that silently
// downgrades: it negotiates X25519MLKEM768 when the client offers only
// hybrid groups, but negotiates X25519 whenever the client also offers
// it, even when hybrid is offered first (the P3 preference probe).
//
// A static CurvePreferences list cannot express this on Go 1.27.4: the
// stdlib TLS 1.3 server sorts PQ groups ahead of classical ones
// (crypto/tls handshake_server_tls13.go, following
// draft-ietf-tls-key-share-prediction-01 section 4), so
// CurvePreferences [X25519, X25519MLKEM768] still negotiates hybrid
// when both are offered. The server therefore selects its
// CurvePreferences per connection via GetConfigForClient, based on the
// groups the ClientHello offered. This deviates from the static config
// in DESIGN.md section 8, which is wrong about stdlib behaviour; the
// observable behaviour (classical whenever offered, hybrid only
// otherwise) is exactly the design's lab-silent-downgrade behaviour.
func StartPreferClassicalTLSServer(cert tls.Certificate, minVersion uint16) (*TLSServer, error) {
	choose := func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		cfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   minVersion,
		}
		offersHybrid, offersClassical := false, false
		for _, g := range hi.SupportedCurves {
			switch g {
			case tls.X25519MLKEM768:
				offersHybrid = true
			case tls.X25519:
				offersClassical = true
			}
		}
		switch {
		case offersClassical:
			cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		case offersHybrid:
			cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		default:
			cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		}
		return cfg, nil
	}
	return startTLSServer(&tls.Config{
		Certificates: []tls.Certificate{cert},
		// Fallback preferences, used only if GetConfigForClient
		// returns nil (it never does here).
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		MinVersion:         minVersion,
		GetConfigForClient: choose,
	})
}

func startTLSServer(cfg *tls.Config) (*TLSServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(ln, cfg)
	s := &TLSServer{
		Addr:  tlsLn.Addr().String(),
		Port:  tlsLn.Addr().(*net.TCPAddr).Port,
		ln:    tlsLn,
		conns: make(map[net.Conn]struct{}),
		done:  make(chan struct{}),
	}
	go s.acceptLoop()
	return s, nil
}

func (s *TLSServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func (s *TLSServer) handle(conn net.Conn) {
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	// The prober closes after the ServerHello on raw probes, and after
	// the handshake on the cert-chain probe; either way the server side
	// just needs the handshake attempt to run and then the connection
	// to go away. A handshake that errors (alert, EOF, version or group
	// mismatch) is normal lab behaviour, not a server failure.
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if tlsConn, ok := conn.(*tls.Conn); ok {
		_ = tlsConn.Handshake()
		// Drain until the client goes away so a completed handshake is
		// not torn down before the client has read the chain.
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	// Defensive: the listener only ever yields *tls.Conn.
	_, _ = io.Copy(io.Discard, conn)
}

// Close stops the listener and closes any open connections.
func (s *TLSServer) Close() error {
	select {
	case <-s.done:
		return nil
	default:
		close(s.done)
	}
	err := s.ln.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := range s.conns {
		conn.Close()
	}
	return err
}
