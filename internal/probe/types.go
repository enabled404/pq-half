// Package probe defines the shared data model for pq-half: probe results,
// per-role verdicts, grades, and the scan result that becomes the proof
// bundle. Every package in this repo builds against these types; do not
// change field names or JSON tags without updating DESIGN.md and the
// bundle fingerprint rules in internal/bundle.
package probe

// Grade is the verdict for one protocol (TLS or SSH) or for the whole scan.
// The five real grades are mutually exclusive and decided by the trees in
// DESIGN.md. UNKNOWN means the probes could not determine a grade (target
// unreachable, handshake errors on every probe, contradictory evidence).
type Grade string

const (
	GradeFullPQ            Grade = "FULL-PQ"
	GradeHybridKEXOnly     Grade = "HYBRID-KEX-ONLY"
	GradeClassicalFallback Grade = "CLASSICAL-FALLBACK"
	GradeSilentDowngrade   Grade = "SILENT-DOWNGRADE"
	GradeClassicalOnly     Grade = "CLASSICAL-ONLY"
	GradeUnknown           Grade = "UNKNOWN"
)

// Role is one of the four independently graded roles. A scan never reports
// a single boolean; every role gets its own verdict with evidence.
type Role string

const (
	RoleKEX        Role = "key-exchange"
	RoleServerAuth Role = "server-authentication"
	RoleClientAuth Role = "client-authentication"
	RoleSigning    Role = "signing"
)

// RoleVerdict is one role's verdict. Verdict values are role-specific
// free strings from a fixed vocabulary (see DESIGN.md); Detail is one
// plain sentence; Evidence lists the probe IDs and observed values that
// support the verdict.
type RoleVerdict struct {
	Role     Role     `json:"role"`
	Verdict  string   `json:"verdict"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence,omitempty"`
}

// TLSProbe is one raw ClientHello probe. Outcome is one of:
// "negotiated" (ServerHello received, group parsed), "hello-retry"
// (HelloRetryRequest received, selected group parsed), "alert" (fatal
// alert received, code in Alert), "transport-error" (TCP/TLS record
// error, see Error), "timeout".
type TLSProbe struct {
	ID                   string   `json:"id"` // P1..P5
	Name                 string   `json:"name"`
	OfferedGroups        []uint16 `json:"offered_groups"`
	OfferedGroupNames    []string `json:"offered_group_names"`
	MaxVersion           uint16   `json:"max_version"` // 0x0304 TLS 1.3, 0x0303 TLS 1.2
	NegotiatedGroup      uint16   `json:"negotiated_group,omitempty"`
	NegotiatedGroupName  string   `json:"negotiated_group_name,omitempty"`
	NegotiatedVersion    uint16   `json:"negotiated_version,omitempty"`
	NegotiatedCipher     uint16   `json:"negotiated_cipher,omitempty"`
	HelloRetryGroup      uint16   `json:"hello_retry_group,omitempty"`
	HelloRetryGroupName  string   `json:"hello_retry_group_name,omitempty"`
	Alert                uint8    `json:"alert,omitempty"`
	AlertDescription     string   `json:"alert_description,omitempty"`
	Outcome              string   `json:"outcome"`
	Error                string   `json:"error,omitempty"`
	ClientHelloSHA256    string   `json:"client_hello_sha256"`
	ClientHelloRawBase64 string   `json:"client_hello_raw_base64,omitempty"` // exact ClientHello record bytes (P1–P4; P5 has none, crypto/tls does not expose them)
	ServerHelloSHA256    string   `json:"server_hello_sha256,omitempty"`
	ServerHelloRawBase64 string   `json:"server_hello_raw_base64,omitempty"` // full ServerHello record bytes
	DurationMs           int64    `json:"duration_ms"`
}

// CertInfo is one certificate from the server's presented chain, in
// presentation order (leaf first). IsPQ is true when the signature
// algorithm is a NIST PQC algorithm (ML-DSA, SLH-DSA) or a hybrid
// composite carrying one.
type CertInfo struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	NotAfter           string `json:"not_after"` // RFC 3339
	IsPQ               bool   `json:"is_pq"`
}

// SSHProbe is one SSH probe. Outcome is one of: "advertised" (server
// KEXINIT parsed, no KEX attempted), "negotiated" (KEX completed),
// "failed" (negotiation failed, see Error), "transport-error", "timeout".
type SSHProbe struct {
	ID                     string   `json:"id"` // S1..S4
	Name                   string   `json:"name"`
	ClientOfferedKEX       []string `json:"client_offered_kex,omitempty"`
	ClientOfferedHostKeys  []string `json:"client_offered_host_keys,omitempty"`
	ServerKEX              []string `json:"server_kex_algorithms,omitempty"`
	ServerHostKeyAlgos     []string `json:"server_host_key_algorithms,omitempty"`
	ServerCiphers          []string `json:"server_ciphers,omitempty"`
	NegotiatedKEX          string   `json:"negotiated_kex,omitempty"`
	NegotiatedHostKeyAlgo  string   `json:"negotiated_host_key_algo,omitempty"`
	Outcome                string   `json:"outcome"`
	Error                  string   `json:"error,omitempty"`
	KEXInitSHA256          string   `json:"kexinit_sha256,omitempty"`
	ServerKEXInitRawBase64 string   `json:"server_kexinit_raw_base64,omitempty"` // exact server KEXINIT payload bytes (S1)
	DurationMs             int64    `json:"duration_ms"`
}

// TLSOutcome is the result of the TLS probe matrix (P1–P5).
type TLSOutcome struct {
	Probes     []TLSProbe `json:"probes"`
	CertChain  []CertInfo `json:"cert_chain"`
	ClientAuth string     `json:"client_auth"` // REQUIRED | NOT-REQUESTED | UNKNOWN
}

// SSHOutcome is the result of the SSH probe matrix (S1–S4).
type SSHOutcome struct {
	Probes []SSHProbe `json:"probes"`
}

// ScanResult is the complete result of one scan. It is the proof bundle's
// payload. Fields excluded from the fingerprint are Fingerprint,
// Signature, SignerPublicKey and StartedAt (see internal/bundle).
type ScanResult struct {
	Tool            string        `json:"tool"` // "pq-half"
	ToolVersion     string        `json:"tool_version"`
	Target          string        `json:"target"` // host as given on the command line
	Host            string        `json:"host"`
	Port            int           `json:"port"`
	SSHPort         int           `json:"ssh_port,omitempty"`
	ProxyUsed       string        `json:"proxy_used,omitempty"` // proxy host:port when dials went through an HTTP CONNECT tunnel (never credentials); "" means direct
	StartedAt       string        `json:"started_at"`           // RFC 3339, excluded from fingerprint
	TLSProbes       []TLSProbe    `json:"tls_probes"`
	TLSCertChain    []CertInfo    `json:"tls_cert_chain,omitempty"`
	TLSClientAuth   string        `json:"tls_client_auth,omitempty"` // REQUIRED | NOT-REQUESTED | UNKNOWN
	SSHProbes       []SSHProbe    `json:"ssh_probes,omitempty"`
	RoleVerdicts    []RoleVerdict `json:"role_verdicts"`
	TLSGrade        Grade         `json:"tls_grade"`
	SSHGrade        Grade         `json:"ssh_grade,omitempty"`
	OverallGrade    Grade         `json:"overall_grade"`
	Fingerprint     string        `json:"fingerprint"`                 // hex SHA-256, see internal/bundle
	Signature       string        `json:"signature,omitempty"`         // base64 Ed25519 signature over the fingerprint bytes
	SignerPublicKey string        `json:"signer_public_key,omitempty"` // base64 Ed25519 public key
}
