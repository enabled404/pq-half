// Certificate generation for the pq-half ground-truth lab.
//
// Test certificates are generated fresh at test time; no private keys are
// checked in. RSA-2048 certs are the classical baseline, ML-DSA-44 certs
// are the post-quantum authentication case. Both are self-signed for
// localhost / 127.0.0.1 with a short lifetime, which is all a lab server
// on loopback needs.
package lab

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"time"
)

// GenerateRSACert returns a self-signed RSA-2048 TLS server certificate
// for localhost / 127.0.0.1.
func GenerateRSACert() (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	return selfSignedCert(key.Public(), key)
}

// GenerateMLDSACert returns a self-signed ML-DSA-44 TLS server
// certificate for localhost / 127.0.0.1.
//
// This relies on the verified Go 1.27.4 behaviour (DESIGN.md section 1):
// crypto/mldsa.GenerateKey works, x509.CreateCertificate accepts an
// ML-DSA-44 key, and tls.X509KeyPair accepts the resulting cert/key pair.
func GenerateMLDSACert() (tls.Certificate, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		return tls.Certificate{}, err
	}
	return selfSignedCert(key.Public(), key)
}

// selfSignedCert builds a self-signed server certificate for localhost /
// 127.0.0.1 from the given public key and signer and returns it as a
// tls.Certificate ready to serve.
func selfSignedCert(pub crypto.PublicKey, priv crypto.Signer) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return tls.X509KeyPair(certPEM, keyPEM)
}
