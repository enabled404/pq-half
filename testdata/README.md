# testdata

Lab test certificates are generated fresh at test time by
`internal/lab` (`GenerateRSACert`, `GenerateMLDSACert` in `cert.go`)
using `crypto/rsa` / `crypto/mldsa` and `crypto/x509`. No private keys
are checked in here, by design (DESIGN.md section 8).

This directory holds no fixtures today. If a future test needs a public
fixture (e.g. a captured ClientHello or KEXINIT byte blob), it belongs
here, public material only, never a private key.
