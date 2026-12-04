package lab

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// SSHServer is a lab SSH server on 127.0.0.1 with an ephemeral port. Two
// flavours exist:
//
//   - a real x/crypto/ssh server (StartSSHServer) that completes key
//     exchange with an Ed25519 host key and no client authentication;
//   - a raw KEXINIT-only server (StartRawKEXINITServer) that sends its
//     version string and one KEXINIT packet advertising whatever KEX and
//     host-key algorithms it is configured with, then closes. It never
//     completes a handshake; it exists to prove advertisement-level
//     claims (DESIGN.md section 5 note on SSH FULL-PQ).
type SSHServer struct {
	Addr string
	Port int

	ln    net.Listener
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	done  chan struct{}
}

// StartSSHServer starts a real SSH server offering exactly kex (in
// preference order) with a fresh Ed25519 host key. Clients may connect
// without authentication (NoClientAuth); the server holds each connection
// briefly after the handshake and then closes it, because the prober only
// needs the key exchange, not a session.
func StartSSHServer(kex []string) (*SSHServer, error) {
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		return nil, err
	}
	config := &ssh.ServerConfig{
		NoClientAuth: true,
		KeyExchanges: kex,
	}
	config.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &SSHServer{
		Addr:  ln.Addr().String(),
		Port:  ln.Addr().(*net.TCPAddr).Port,
		ln:    ln,
		conns: make(map[net.Conn]struct{}),
		done:  make(chan struct{}),
	}
	go s.acceptLoop(config)
	return s, nil
}

func (s *SSHServer) acceptLoop(config *ssh.ServerConfig) {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go s.handleSSH(conn, config)
	}
}

func (s *SSHServer) handleSSH(conn net.Conn, config *ssh.ServerConfig) {
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	// A failed handshake (no common KEX, no common host-key algorithm,
	// client gone) is normal lab behaviour, not a server failure.
	_, _, _, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return
	}
	// Hold the connection briefly so the client side of the handshake
	// can finish reading; the prober closes it when it is done.
	time.Sleep(10 * time.Second)
}

// StartRawKEXINITServer starts a server that, per connection, writes its
// SSH version string and a single KEXINIT packet advertising kexAlgos
// and hostKeyAlgos, then closes. No key exchange is ever performed.
func StartRawKEXINITServer(kexAlgos, hostKeyAlgos []string) (*SSHServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &SSHServer{
		Addr:  ln.Addr().String(),
		Port:  ln.Addr().(*net.TCPAddr).Port,
		ln:    ln,
		conns: make(map[net.Conn]struct{}),
		done:  make(chan struct{}),
	}
	go s.acceptLoopRaw(kexAlgos, hostKeyAlgos)
	return s, nil
}

func (s *SSHServer) acceptLoopRaw(kexAlgos, hostKeyAlgos []string) {
	packet, err := buildKEXINITPacket(kexAlgos, hostKeyAlgos)
	if err != nil {
		return
	}
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = struct{}{}
		s.mu.Unlock()
		go func(conn net.Conn) {
			defer func() {
				conn.Close()
				s.mu.Lock()
				delete(s.conns, conn)
				s.mu.Unlock()
			}()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Write([]byte("SSH-2.0-pq-half-lab\r\n"))
			_, _ = conn.Write(packet)
			// Give the client time to read before the FIN; the bytes
			// are already in the kernel buffers either way, but a
			// client that is slow to read must not meet a RST.
			time.Sleep(500 * time.Millisecond)
		}(conn)
	}
}

// buildKEXINITPacket builds one SSH binary packet (RFC 4253 section 6)
// carrying an SSH_MSG_KEXINIT payload (type 20) with the given KEX and
// server host-key algorithm lists. The remaining name-lists are fixed
// minimal values; the lab only makes claims about KEX and host keys.
func buildKEXINITPacket(kexAlgos, hostKeyAlgos []string) ([]byte, error) {
	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		return nil, err
	}
	payload := []byte{20} // SSH_MSG_KEXINIT
	payload = append(payload, cookie...)
	writeList := func(list []string) {
		joined := ""
		for i, item := range list {
			if i > 0 {
				joined += ","
			}
			joined += item
		}
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(joined)))
		payload = append(payload, lenBuf[:]...)
		payload = append(payload, joined...)
	}
	writeList(kexAlgos)                   // kex_algorithms
	writeList(hostKeyAlgos)               // server_host_key_algorithms
	writeList([]string{"aes128-ctr"})     // encryption_algorithms_client_to_server
	writeList([]string{"aes128-ctr"})     // encryption_algorithms_server_to_client
	writeList([]string{"hmac-sha2-256"})  // mac_algorithms_client_to_server
	writeList([]string{"hmac-sha2-256"})  // mac_algorithms_server_to_client
	writeList([]string{"none"})           // compression_algorithms_client_to_server
	writeList([]string{"none"})           // compression_algorithms_server_to_client
	writeList(nil)                        // languages_client_to_server
	writeList(nil)                        // languages_server_to_client
	payload = append(payload, 0)          // first_kex_packet_follows = FALSE
	payload = append(payload, 0, 0, 0, 0) // reserved
	// Padding: at least 4 bytes, total packet length a multiple of 8
	// (the block size for the unencrypted initial exchange).
	padLen := 8 - ((4 + 1 + len(payload)) % 8)
	if padLen < 4 {
		padLen += 8
	}
	padding := make([]byte, padLen)
	if _, err := rand.Read(padding); err != nil {
		return nil, err
	}
	packet := make([]byte, 0, 4+1+len(payload)+padLen)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(1+len(payload)+padLen))
	packet = append(packet, lenBuf[:]...)
	packet = append(packet, byte(padLen))
	packet = append(packet, payload...)
	packet = append(packet, padding...)
	if len(packet) != 4+1+len(payload)+padLen {
		return nil, fmt.Errorf("lab: internal KEXINIT packet length mismatch")
	}
	return packet, nil
}

// Close stops the listener and closes any open connections.
func (s *SSHServer) Close() error {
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
