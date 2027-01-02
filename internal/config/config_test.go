package config

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCertificatesFromDirPairsByPublicKey(t *testing.T) {
	dir := t.TempDir()

	// File names are deliberately unrelated to prove pairing uses public keys
	// and that the key file names define the order.
	writePair(t, dir, "omega.crt", "zeta.key", newKey(t, "rsa"), nil, nil)
	writePair(t, dir, "alpha.crt", "beta.key", newKey(t, "ecdsa"), nil, nil)
	writePair(t, dir, "mid.crt", "gamma.key", newKey(t, "mldsa"), nil, nil)

	certificates, err := certificatesFromDir(dir)
	if err != nil {
		t.Fatalf("certificatesFromDir() error = %v", err)
	}

	wantAlgorithms := []x509.PublicKeyAlgorithm{x509.ECDSA, x509.MLDSA, x509.RSA}
	if len(certificates) != len(wantAlgorithms) {
		t.Fatalf("got %d certificates, want %d", len(certificates), len(wantAlgorithms))
	}

	for index, want := range wantAlgorithms {
		got := certificates[index].Leaf.PublicKeyAlgorithm
		if got != want {
			t.Errorf("certificate %d public key algorithm = %v, want %v", index, got, want)
		}
	}
}

func TestCertificatesFromDirBundledPEM(t *testing.T) {
	dir := t.TempDir()

	key := newKey(t, "ecdsa")
	certificate := createCertificate(t, key, nil, nil)

	contents := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})
	contents = append(contents, encodePrivateKey(t, key)...)

	if err := os.WriteFile(filepath.Join(dir, "bundle.pem"), contents, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}

	certificates, err := certificatesFromDir(dir)
	if err != nil {
		t.Fatalf("certificatesFromDir() error = %v", err)
	}

	if len(certificates) != 1 {
		t.Fatalf("got %d certificates, want 1", len(certificates))
	}
	if got := certificates[0].Leaf.PublicKeyAlgorithm; got != x509.ECDSA {
		t.Errorf("public key algorithm = %v, want ECDSA", got)
	}
}

func TestCertificatesFromDirKeepsChain(t *testing.T) {
	dir := t.TempDir()

	issuerKey := newKey(t, "ecdsa")
	issuer := createCertificate(t, issuerKey, nil, nil)

	leafKey := newKey(t, "rsa")
	leaf := createCertificate(t, leafKey, issuer, issuerKey)

	writeCertificates(t, filepath.Join(dir, "server.pem"), leaf, issuer)
	writePrivateKey(t, filepath.Join(dir, "server.key"), leafKey)

	certificates, err := certificatesFromDir(dir)
	if err != nil {
		t.Fatalf("certificatesFromDir() error = %v", err)
	}

	if len(certificates) != 1 {
		t.Fatalf("got %d certificates, want 1", len(certificates))
	}

	chain := certificates[0].Certificate
	if len(chain) != 2 {
		t.Fatalf("got a chain of %d certificates, want 2", len(chain))
	}
	if !bytes.Equal(chain[0], leaf.Raw) || !bytes.Equal(chain[1], issuer.Raw) {
		t.Error("chain does not contain the leaf followed by its issuer")
	}
}

func TestCertificatesFromDirKeyWithoutCertificate(t *testing.T) {
	dir := t.TempDir()

	writePrivateKey(t, filepath.Join(dir, "lonely.key"), newKey(t, "rsa"))

	_, err := certificatesFromDir(dir)
	if err == nil {
		t.Fatal("certificatesFromDir() succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "lonely.key") {
		t.Errorf("error = %q, want it to mention the key file", err)
	}
}

func TestCertificatesFromDirWithoutPEMBlocks(t *testing.T) {
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("not PEM"), 0o600); err != nil {
		t.Fatalf("write README: %v", err)
	}

	_, err := certificatesFromDir(dir)
	if err == nil {
		t.Fatal("certificatesFromDir() succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "no certificate or private-key PEM blocks") {
		t.Errorf("error = %q, want an explanation that no key material was found", err)
	}
}

func TestCertificatesFromDirWithoutPrivateKeys(t *testing.T) {
	dir := t.TempDir()

	certificate := createCertificate(t, newKey(t, "ecdsa"), nil, nil)
	writeCertificates(t, filepath.Join(dir, "cert.crt"), certificate)

	_, err := certificatesFromDir(dir)
	if err == nil {
		t.Fatal("certificatesFromDir() succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "no private keys") {
		t.Errorf("error = %q, want an explanation that no private keys were found", err)
	}
}

func TestCertificatesFromDirSkipsCertificateWithoutKey(t *testing.T) {
	dir := t.TempDir()

	stray := createCertificate(t, newKey(t, "rsa"), nil, nil)
	writeCertificates(t, filepath.Join(dir, "stray.crt"), stray)
	writePair(t, dir, "serve.crt", "serve.key", newKey(t, "ecdsa"), nil, nil)

	certificates, err := certificatesFromDir(dir)
	if err != nil {
		t.Fatalf("certificatesFromDir() error = %v", err)
	}

	if len(certificates) != 1 {
		t.Fatalf("got %d certificates, want 1", len(certificates))
	}
	if got := certificates[0].Leaf.PublicKeyAlgorithm; got != x509.ECDSA {
		t.Errorf("public key algorithm = %v, want ECDSA", got)
	}
}

func TestTLSConfigCertDir(t *testing.T) {
	dir := t.TempDir()

	writePair(t, dir, "rsa.crt", "rsa.key", newKey(t, "rsa"), nil, nil)
	writePair(t, dir, "ecdsa.crt", "ecdsa.key", newKey(t, "ecdsa"), nil, nil)

	serverConfig, err := Config{CertDir: dir}.TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig() error = %v", err)
	}

	if len(serverConfig.Certificates) != 2 {
		t.Errorf("got %d certificates, want 2", len(serverConfig.Certificates))
	}
	if serverConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %#x, want TLS 1.2", serverConfig.MinVersion)
	}
	if len(serverConfig.NextProtos) != 2 || serverConfig.NextProtos[0] != "h2" {
		t.Errorf("NextProtos = %v, want h2 first", serverConfig.NextProtos)
	}
}

func TestTLSConfigSinglePair(t *testing.T) {
	dir := t.TempDir()

	writePair(t, dir, "server.crt", "server.key", newKey(t, "rsa"), nil, nil)

	serverConfig, err := Config{
		CertFile: filepath.Join(dir, "server.crt"),
		KeyFile:  filepath.Join(dir, "server.key"),
	}.TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig() error = %v", err)
	}

	if len(serverConfig.Certificates) != 1 {
		t.Errorf("got %d certificates, want 1", len(serverConfig.Certificates))
	}
}

func TestTLSConfigRejectsMixedSources(t *testing.T) {
	dir := t.TempDir()

	_, err := Config{
		CertDir:  dir,
		CertFile: filepath.Join(dir, "server.crt"),
		KeyFile:  filepath.Join(dir, "server.key"),
	}.TLSConfig()
	if err == nil {
		t.Fatal("TLSConfig() succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "-cert-dir") {
		t.Errorf("error = %q, want it to mention -cert-dir", err)
	}
}

func TestTLSConfigRequiresCertificateMaterial(t *testing.T) {
	_, err := Config{}.TLSConfig()
	if err == nil {
		t.Fatal("TLSConfig() succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "-cert-dir") {
		t.Errorf("error = %q, want it to mention the available options", err)
	}
}

func TestTLSConfigMissingCertDir(t *testing.T) {
	_, err := Config{CertDir: filepath.Join(t.TempDir(), "missing")}.TLSConfig()
	if err == nil {
		t.Fatal("TLSConfig() succeeded, want an error")
	}
}

// TestCertificateSelection proves that a multi-certificate server picks a
// different certificate depending on the client's capabilities and on the
// directory order.
func TestCertificateSelection(t *testing.T) {
	tests := []struct {
		name             string
		kinds            []string
		clientMaxVersion uint16
		wantAlgorithm    x509.PublicKeyAlgorithm
	}{
		{
			name:          "first compatible certificate wins",
			kinds:         []string{"ecdsa", "rsa"},
			wantAlgorithm: x509.ECDSA,
		},
		{
			name:          "list order changes the selection",
			kinds:         []string{"rsa", "ecdsa"},
			wantAlgorithm: x509.RSA,
		},
		{
			name:          "mldsa certificate is selected on TLS 1.3",
			kinds:         []string{"mldsa", "rsa"},
			wantAlgorithm: x509.MLDSA,
		},
		{
			name:             "mldsa certificate is skipped on TLS 1.2",
			kinds:            []string{"mldsa", "rsa"},
			clientMaxVersion: tls.VersionTLS12,
			wantAlgorithm:    x509.RSA,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			for index, kind := range test.kinds {
				name := fmt.Sprintf("%02d_%s", index, kind)
				writePair(t, dir, name+".crt", name+".key", newKey(t, kind), nil, nil)
			}

			serverConfig, err := Config{CertDir: dir}.TLSConfig()
			if err != nil {
				t.Fatalf("TLSConfig() error = %v", err)
			}

			clientConfig := &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         "localhost",
				MaxVersion:         test.clientMaxVersion,
			}

			if got := negotiatedAlgorithm(t, serverConfig, clientConfig); got != test.wantAlgorithm {
				t.Errorf("negotiated certificate = %v, want %v", got, test.wantAlgorithm)
			}
		})
	}
}

// negotiatedAlgorithm completes a handshake against a server using
// serverConfig and returns the public-key algorithm of the selected
// certificate.
func negotiatedAlgorithm(t *testing.T, serverConfig, clientConfig *tls.Config) x509.PublicKeyAlgorithm {
	t.Helper()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverConfig)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serverErrors := make(chan error, 1)
	go func() {
		connection, err := listener.Accept()
		if err != nil {
			serverErrors <- err

			return
		}
		defer connection.Close()

		// Reading drives the server handshake and blocks until the client
		// closes the connection.
		_, err = io.Copy(io.Discard, connection)
		serverErrors <- err
	}()

	connection, err := tls.Dial("tcp", listener.Addr().String(), clientConfig)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	state := connection.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		_ = connection.Close()
		t.Fatal("server did not send a certificate")
	}

	_ = connection.Close()

	if err := <-serverErrors; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	return state.PeerCertificates[0].PublicKeyAlgorithm
}

func newKey(t *testing.T, kind string) crypto.Signer {
	t.Helper()

	switch kind {
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("generate RSA key: %v", err)
		}

		return key
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate ECDSA key: %v", err)
		}

		return key
	case "mldsa":
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("generate ML-DSA key: %v", err)
		}

		return key
	default:
		t.Fatalf("unknown key kind %q", kind)

		return nil
	}
}

// createCertificate issues a certificate for key. When issuer is nil the
// certificate is self-signed.
func createCertificate(t *testing.T, key crypto.Signer, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial number: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}

	if issuer == nil {
		template.IsCA = true
		issuer = template
		issuerKey = key
	}

	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}

	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}

	return certificate
}

// writePair writes a certificate and its PKCS#8 private key as separate files.
func writePair(t *testing.T, dir, certName, keyName string, key crypto.Signer, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()

	certificate := createCertificate(t, key, issuer, issuerKey)
	writeCertificates(t, filepath.Join(dir, certName), certificate)
	writePrivateKey(t, filepath.Join(dir, keyName), key)

	return certificate
}

func writeCertificates(t *testing.T, path string, certificates ...*x509.Certificate) {
	t.Helper()

	var contents []byte
	for _, certificate := range certificates {
		contents = append(contents, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}

	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func writePrivateKey(t *testing.T, path string, key crypto.Signer) {
	t.Helper()

	if err := os.WriteFile(path, encodePrivateKey(t, key), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func encodePrivateKey(t *testing.T, key crypto.Signer) []byte {
	t.Helper()

	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}
