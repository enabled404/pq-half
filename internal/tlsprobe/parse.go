package tlsprobe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
)

// helloRetryRandom is the well-known ServerHello random value that marks a
// HelloRetryRequest (RFC 8446 section 4.1.4).
var helloRetryRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// serverResponse is one parsed server reply to a raw ClientHello: a
// ServerHello, a HelloRetryRequest, or a fatal alert. raw holds the full
// TLS record bytes of that reply.
type serverResponse struct {
	kind    string // "serverhello", "helloretry", "alert"
	group   uint16 // negotiated group (ServerHello key_share) or selected group (HRR)
	version uint16 // negotiated version (supported_versions, else legacy_version)
	cipher  uint16 // negotiated cipher suite
	alert   uint8  // alert description code, when kind == "alert"
	raw     []byte
}

// readServerResponse reads TLS records from conn until a ServerHello,
// HelloRetryRequest, or alert arrives. ChangeCipherSpec and unrelated
// handshake messages are skipped. It returns an error on EOF, reset, or
// timeout without a ServerHello/HRR/alert.
func readServerResponse(conn net.Conn) (*serverResponse, error) {
	for i := 0; i < 16; i++ {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return nil, err
		}
		recType := header[0]
		length := int(binary.BigEndian.Uint16(header[3:5]))
		if length > 65535 {
			return nil, fmt.Errorf("tlsprobe: implausible TLS record length %d", length)
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, err
		}
		raw := append(append([]byte{}, header...), payload...)

		switch recType {
		case 21: // alert
			if len(payload) < 2 {
				return nil, fmt.Errorf("tlsprobe: short alert record (%d bytes)", len(payload))
			}
			return &serverResponse{kind: "alert", alert: payload[1], raw: raw}, nil
		case 22: // handshake
			rest := payload
			for len(rest) >= 4 {
				hsType := rest[0]
				hsLen := int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])
				if len(rest) < 4+hsLen {
					break
				}
				if hsType == 2 { // ServerHello / HelloRetryRequest
					return parseServerHello(rest[4:4+hsLen], raw)
				}
				rest = rest[4+hsLen:]
			}
			// No ServerHello in this record; keep reading.
		case 20: // ChangeCipherSpec (TLS 1.2 middlebox compat); skip.
		default:
			// Unknown record type; skip and keep reading.
		}
	}
	return nil, fmt.Errorf("tlsprobe: no ServerHello received")
}

// parseServerHello parses a ServerHello handshake body. When the random
// equals the well-known HRR value the message is a HelloRetryRequest and
// the key_share extension carries only the selected_group.
func parseServerHello(body []byte, raw []byte) (*serverResponse, error) {
	if len(body) < 34 {
		return nil, fmt.Errorf("tlsprobe: short ServerHello (%d bytes)", len(body))
	}
	resp := &serverResponse{kind: "serverhello", raw: raw}
	resp.version = binary.BigEndian.Uint16(body[0:2])
	if bytes.Equal(body[2:34], helloRetryRandom[:]) {
		resp.kind = "helloretry"
	}
	pos := 34
	// session_id_echo
	if pos >= len(body) {
		return nil, fmt.Errorf("tlsprobe: truncated ServerHello at session_id")
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return nil, fmt.Errorf("tlsprobe: truncated ServerHello session_id")
	}
	pos += sidLen
	// cipher_suite
	if pos+2 > len(body) {
		return nil, fmt.Errorf("tlsprobe: truncated ServerHello at cipher_suite")
	}
	resp.cipher = binary.BigEndian.Uint16(body[pos : pos+2])
	pos += 2
	// compression_method
	if pos >= len(body) {
		return nil, fmt.Errorf("tlsprobe: truncated ServerHello at compression")
	}
	pos++
	// extensions
	if pos+2 > len(body) {
		return nil, fmt.Errorf("tlsprobe: truncated ServerHello at extensions")
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(body) {
		return nil, fmt.Errorf("tlsprobe: truncated ServerHello extensions")
	}
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return nil, fmt.Errorf("tlsprobe: truncated ServerHello extension %d", extType)
		}
		data := body[pos : pos+extLen]
		pos += extLen
		switch extType {
		case 43: // supported_versions
			if len(data) >= 2 {
				resp.version = binary.BigEndian.Uint16(data[0:2])
			}
		case 51: // key_share
			if resp.kind == "helloretry" {
				// HRR key_share: selected_group only.
				if len(data) >= 2 {
					resp.group = binary.BigEndian.Uint16(data[0:2])
				}
			} else if len(data) >= 2 {
				resp.group = binary.BigEndian.Uint16(data[0:2])
			}
		}
	}
	return resp, nil
}

// AlertDescription returns the standard description for a TLS alert code
// (RFC 8446 section 6.2). Unknown codes render as unknown alert (<code>).
func AlertDescription(code uint8) string {
	switch code {
	case 0:
		return "close_notify"
	case 10:
		return "unexpected_message"
	case 20:
		return "bad_record_mac"
	case 21:
		return "decryption_failed"
	case 22:
		return "record_overflow"
	case 30:
		return "decompression_failure"
	case 40:
		return "handshake_failure"
	case 41:
		return "no_certificate"
	case 42:
		return "bad_certificate"
	case 43:
		return "unsupported_certificate"
	case 44:
		return "certificate_revoked"
	case 45:
		return "certificate_expired"
	case 46:
		return "certificate_unknown"
	case 47:
		return "illegal_parameter"
	case 48:
		return "unknown_ca"
	case 49:
		return "access_denied"
	case 50:
		return "decode_error"
	case 51:
		return "decrypt_error"
	case 60:
		return "export_restriction"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 86:
		return "inappropriate_fallback"
	case 90:
		return "user_canceled"
	case 100:
		return "no_renegotiation"
	case 109:
		return "unsupported_extension"
	case 110:
		return "unrecognized_name"
	case 111:
		return "bad_certificate_status_response"
	case 112:
		return "unknown_psk_identity"
	case 113:
		return "certificate_required"
	case 114:
		return "no_application_protocol"
	case 115:
		return "bad_certificate_hash_value"
	case 116:
		return "missing_extension"
	case 117:
		return "unrecognized_cipher"
	default:
		return fmt.Sprintf("unknown alert (%d)", code)
	}
}
