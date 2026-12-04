// Package tlsprobe implements the pq-half TLS probe matrix (P1–P5,
// DESIGN.md section 3): raw hand-crafted TLS ClientHello records for
// P1–P4, a crypto/tls handshake for the P5 certificate-chain probe, and
// parsing of ServerHello, HelloRetryRequest, and fatal alerts.
package tlsprobe

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
)

// Named-group IDs (DESIGN.md section 3 group name table). The values are
// taken from crypto/tls so they cannot drift from the stdlib.
const (
	GroupX25519             uint16 = uint16(tls.X25519)
	GroupSecP256r1          uint16 = uint16(tls.CurveP256)
	GroupSecP384r1          uint16 = uint16(tls.CurveP384)
	GroupSecP521r1          uint16 = uint16(tls.CurveP521)
	GroupX25519MLKEM768     uint16 = uint16(tls.X25519MLKEM768)
	GroupSecP256r1MLKEM768  uint16 = uint16(tls.SecP256r1MLKEM768)
	GroupSecP384r1MLKEM1024 uint16 = uint16(tls.SecP384r1MLKEM1024)
	GroupMLKEM1024          uint16 = uint16(tls.MLKEM1024)
)

// TLS versions used in ClientHello construction.
const (
	versionTLS12 uint16 = 0x0303
	versionTLS13 uint16 = 0x0304
)

// signatureAlgorithms is the signature_algorithms extension value sent in
// every raw ClientHello (DESIGN.md section 3). The ML-DSA schemes are
// listed first so a PQ-cert server can present its certificate.
var signatureAlgorithms = []uint16{
	uint16(tls.MLDSA44), // 0x0904
	uint16(tls.MLDSA65), // 0x0905
	uint16(tls.MLDSA87), // 0x0906
	uint16(tls.Ed25519), // 0x0807
	0x0804,              // rsa_pss_rsae_sha256
	0x0401,              // rsa_pkcs1_sha256
	0x0403,              // ecdsa_secp256r1_sha256
}

// tls13CipherSuites is the cipher-suite list for the TLS 1.3 probes
// (DESIGN.md section 3).
var tls13CipherSuites = []uint16{0x1301, 0x1302, 0x1303}

// tls12CipherSuites are the TLS 1.2 ECDHE suites offered by P4 in
// addition to the TLS 1.3 suites. DESIGN.md section 3 lists only the
// TLS 1.3 suites for every raw ClientHello, but a TLS 1.2 server cannot
// negotiate a TLS 1.3 suite, so a P4 built exactly that way could never
// observe a TLS 1.2 path. Offering the TLS 1.2 suites as well keeps P4
// able to answer its question; the deviation is noted in the task
// report and the TLS 1.3 suites are still offered first.
var tls12CipherSuites = []uint16{
	0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
	0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
}

// GroupName returns the DESIGN.md section 3 name for a TLS named group.
// Unknown groups render as unknown(0x....) with a lowercase hex ID.
func GroupName(id uint16) string {
	switch id {
	case GroupX25519:
		return "X25519"
	case GroupSecP256r1:
		return "secp256r1"
	case GroupSecP384r1:
		return "secp384r1"
	case GroupSecP521r1:
		return "secp521r1"
	case GroupX25519MLKEM768:
		return "X25519MLKEM768"
	case GroupSecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case GroupSecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case GroupMLKEM1024:
		return "MLKEM1024"
	default:
		return fmt.Sprintf("unknown(0x%04x)", id)
	}
}

// IsHybridGroup reports whether the group is a hybrid or pure post-quantum
// KEM group (any group carrying an ML-KEM component).
func IsHybridGroup(id uint16) bool {
	switch id {
	case GroupX25519MLKEM768, GroupSecP256r1MLKEM768, GroupSecP384r1MLKEM1024, GroupMLKEM1024:
		return true
	default:
		return false
	}
}

// IsClassicalGroup reports whether the group is a classical ECDH group.
func IsClassicalGroup(id uint16) bool {
	switch id {
	case GroupX25519, GroupSecP256r1, GroupSecP384r1, GroupSecP521r1:
		return true
	default:
		return false
	}
}

// keyShareForGroup generates a real key share for the given group, in the
// on-the-wire format of the key_share extension. The component order
// follows draft-ietf-tls-ecdhe-mlkem-02 section 4.1: for X25519MLKEM768
// the ML-KEM encapsulation key comes first, then the X25519 share; for
// the other hybrid groups the ECDH share comes first. A malformed share
// would make the server abort for malformed input instead of answering
// the real question, so every offered group gets a well-formed share.
func keyShareForGroup(group uint16) ([]byte, error) {
	switch group {
	case GroupX25519:
		return ecdhPublicBytes(ecdh.X25519())
	case GroupSecP256r1:
		return ecdhPublicBytes(ecdh.P256())
	case GroupSecP384r1:
		return ecdhPublicBytes(ecdh.P384())
	case GroupSecP521r1:
		return ecdhPublicBytes(ecdh.P521())
	case GroupX25519MLKEM768:
		// draft-ietf-tls-ecdhe-mlkem-02 section 4.1: for
		// X25519MLKEM768 the ML-KEM-768 encapsulation key comes
		// FIRST, followed by the X25519 share. (The other hybrid
		// groups put the ECDH share first.) Getting this backwards
		// makes the server reject the share as invalid — or worse,
		// silently accept a mangled share and fail only at Finished.
		ek, err := mlkem768EncapsulationKey()
		if err != nil {
			return nil, err
		}
		x, err := ecdhPublicBytes(ecdh.X25519())
		if err != nil {
			return nil, err
		}
		return append(ek, x...), nil
	case GroupSecP256r1MLKEM768:
		// ECDH share first, then the ML-KEM-768 encapsulation key.
		p, err := ecdhPublicBytes(ecdh.P256())
		if err != nil {
			return nil, err
		}
		ek, err := mlkem768EncapsulationKey()
		if err != nil {
			return nil, err
		}
		return append(p, ek...), nil
	case GroupSecP384r1MLKEM1024:
		// ECDH share first, then the ML-KEM-1024 encapsulation key.
		p, err := ecdhPublicBytes(ecdh.P384())
		if err != nil {
			return nil, err
		}
		ek, err := mlkem1024EncapsulationKey()
		if err != nil {
			return nil, err
		}
		return append(p, ek...), nil
	case GroupMLKEM1024:
		return mlkem1024EncapsulationKey()
	default:
		return nil, fmt.Errorf("tlsprobe: no key share generator for group %s (%d)", GroupName(group), group)
	}
}

func ecdhPublicBytes(curve ecdh.Curve) ([]byte, error) {
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tlsprobe: generating ECDH key: %w", err)
	}
	return priv.PublicKey().Bytes(), nil
}

func mlkem768EncapsulationKey() ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("tlsprobe: generating ML-KEM-768 key: %w", err)
	}
	return dk.EncapsulationKey().Bytes(), nil
}

func mlkem1024EncapsulationKey() ([]byte, error) {
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("tlsprobe: generating ML-KEM-1024 key: %w", err)
	}
	return dk.EncapsulationKey().Bytes(), nil
}

// buildClientHello builds a complete TLS record carrying a ClientHello by
// hand (TLSPlaintext type 22, legacy version 0x0301). Extensions are
// emitted in DESIGN.md section 3 order: server_name, supported_groups,
// signature_algorithms, supported_versions (when includeVersions is set),
// key_share. Session ID is empty and the random is 32 bytes from
// crypto/rand.
func buildClientHello(host string, groups []uint16, cipherSuites []uint16, maxVersion uint16, includeVersions bool) ([]byte, error) {
	random := make([]byte, 32)
	if _, err := rand.Read(random); err != nil {
		return nil, fmt.Errorf("tlsprobe: generating ClientHello random: %w", err)
	}

	var ext []byte
	// server_name (0): SNI = target host.
	{
		var data []byte
		name := []byte(host)
		list := []byte{0x00} // host_name
		list = appendU16(list, uint16(len(name)))
		list = append(list, name...)
		data = appendU16(data, uint16(len(list)))
		data = append(data, list...)
		ext = appendExtension(ext, 0, data)
	}
	// supported_groups (10).
	{
		var data []byte
		data = appendU16(data, uint16(2*len(groups)))
		for _, g := range groups {
			data = appendU16(data, g)
		}
		ext = appendExtension(ext, 10, data)
	}
	// signature_algorithms (13).
	{
		var data []byte
		data = appendU16(data, uint16(2*len(signatureAlgorithms)))
		for _, s := range signatureAlgorithms {
			data = appendU16(data, s)
		}
		ext = appendExtension(ext, 13, data)
	}
	// supported_versions (43), P1–P3 only.
	if includeVersions {
		data := []byte{0x02, byte(maxVersion >> 8), byte(maxVersion)}
		ext = appendExtension(ext, 43, data)
	}
	// key_share (51): a real share for every offered group.
	{
		var shares []byte
		for _, g := range groups {
			share, err := keyShareForGroup(g)
			if err != nil {
				return nil, err
			}
			shares = appendU16(shares, g)
			shares = appendU16(shares, uint16(len(share)))
			shares = append(shares, share...)
		}
		data := appendU16([]byte{}, uint16(len(shares)))
		data = append(data, shares...)
		ext = appendExtension(ext, 51, data)
	}

	var body []byte
	body = appendU16(body, 0x0303) // legacy_version
	body = append(body, random...)
	body = append(body, 0x00) // session_id length 0
	body = appendU16(body, uint16(2*len(cipherSuites)))
	for _, c := range cipherSuites {
		body = appendU16(body, c)
	}
	body = append(body, 0x01, 0x00) // compression_methods: length 1, null
	body = appendU16(body, uint16(len(ext)))
	body = append(body, ext...)

	// Handshake message: type 1 (ClientHello) + uint24 length.
	handshake := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	handshake = append(handshake, body...)

	// TLS record: type 22, legacy version 0x0301.
	record := []byte{0x16, 0x03, 0x01, byte(len(handshake) >> 8), byte(len(handshake))}
	record = append(record, handshake...)
	return record, nil
}

func appendExtension(ext []byte, typ uint16, data []byte) []byte {
	ext = appendU16(ext, typ)
	ext = appendU16(ext, uint16(len(data)))
	ext = append(ext, data...)
	return ext
}

func appendU16(b []byte, v uint16) []byte {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], v)
	return append(b, buf[:]...)
}
