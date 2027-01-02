package analyzer

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/jsandas/tls-client-scanner/internal/clienthello"
	"github.com/jsandas/tls-client-scanner/internal/report"
)

func TestAnalyzeReportsAdvertisedCapabilities(t *testing.T) {
	t.Parallel()

	result := Analyze(clienthello.Hello{
		SupportedVersions: []uint16{tls.VersionTLS13, 0x7a7a},
		CipherSuites:      []uint16{tls.TLS_AES_128_GCM_SHA256},
		SupportedGroups:   []tls.CurveID{tls.X25519MLKEM768},
		SignatureSchemes:  []tls.SignatureScheme{tls.PSSWithSHA256},
		NextProtocols:     []string{"h2"},
	}, nil)

	if result.SchemaVersion != report.SchemaVersion {
		t.Fatalf("SchemaVersion = %q, want %q", result.SchemaVersion, report.SchemaVersion)
	}

	if result.Groups[0].Name != "X25519MLKEM768" || !result.Groups[0].PostQuantum {
		t.Fatalf("group = %+v, want known post-quantum group", result.Groups[0])
	}

	if !result.Protocols[1].GREASE || result.Protocols[1].Name != "GREASE" {
		t.Fatalf("GREASE protocol = %+v, want GREASE flag and name", result.Protocols[1])
	}
}

func TestAnalyzeNamesGREASEAndUnknownCapabilities(t *testing.T) {
	t.Parallel()

	result := Analyze(clienthello.Hello{
		SupportedVersions: []uint16{0x7a7a, 0xffff},
		CipherSuites:      []uint16{0x0a0a, 0xffff},
		SupportedGroups:   []tls.CurveID{0x1a1a, 0xffff},
		SignatureSchemes:  []tls.SignatureScheme{0x2a2a, 0xffff},
	}, nil)

	sections := []struct {
		name string
		caps []report.Capability
	}{
		{name: "protocols", caps: result.Protocols},
		{name: "cipher suites", caps: result.CipherSuites},
		{name: "groups", caps: result.Groups},
		{name: "signatures", caps: result.Signatures},
	}

	for _, section := range sections {
		grease := section.caps[0]
		if !grease.GREASE || grease.Name != "GREASE" {
			t.Errorf("%s[0] = %+v, want GREASE=true and Name=\"GREASE\"", section.name, grease)
		}

		unknown := section.caps[1]
		if unknown.GREASE || unknown.Known || unknown.Name != "unknown_0xffff" {
			t.Errorf("%s[1] = %+v, want GREASE=false, Known=false, Name=\"unknown_0xffff\"", section.name, unknown)
		}
	}
}

func TestAnalyzeWarnsWhenSupportedVersionsIsAbsent(t *testing.T) {
	t.Parallel()

	result := Analyze(clienthello.Hello{}, nil)

	if len(result.Warnings) != 1 || result.Warnings[0].Code != "supported_versions_absent" {
		t.Fatalf("Warnings = %+v, want supported_versions_absent", result.Warnings)
	}
}

func TestAnalyzeReportsNegotiatedHandshake(t *testing.T) {
	t.Parallel()

	state := &tls.ConnectionState{
		HandshakeComplete: true,
		Version:           tls.VersionTLS13,
		CipherSuite:       tls.TLS_AES_128_GCM_SHA256,
		CurveID:           tls.X25519,
	}
	result := Analyze(clienthello.Hello{}, state)

	if result.Negotiated == nil {
		t.Fatal("Negotiated = nil, want negotiated handshake")
	}

	if result.Negotiated.Protocol.Name != "TLS 1.3" {
		t.Fatalf("Negotiated.Protocol = %+v, want TLS 1.3", result.Negotiated.Protocol)
	}
	if result.Negotiated.CipherSuite.Name != "TLS_AES_128_GCM_SHA256" {
		t.Fatalf("Negotiated.CipherSuite = %+v, want TLS_AES_128_GCM_SHA256", result.Negotiated.CipherSuite)
	}
	if result.Negotiated.KeyExchange.Name != "X25519" {
		t.Fatalf("Negotiated.KeyExchange = %+v, want X25519", result.Negotiated.KeyExchange)
	}
	if result.Negotiated.SignatureKeyType != "" {
		t.Fatalf("Negotiated.SignatureKeyType = %q, want empty without local certificate", result.Negotiated.SignatureKeyType)
	}
}

func TestAnalyzeReportsNegotiatedSignatureKeyType(t *testing.T) {
	t.Parallel()

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey() error = %v", err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey() error = %v", err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey() error = %v", err)
	}

	makeCert := func(t *testing.T, key crypto.Signer) []byte {
		t.Helper()

		now := time.Now()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject: pkix.Name{
				CommonName: "scanner.test",
			},
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			BasicConstraintsValid: true,
		}
		certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
		if err != nil {
			t.Fatalf("CreateCertificate() error = %v", err)
		}

		return certificateDER
	}

	tests := []struct {
		name string
		der  []byte
		want string
	}{
		{name: "rsa 2048", der: makeCert(t, rsaKey), want: "RSA 2048"},
		{name: "ecdsa p256", der: makeCert(t, ecdsaKey), want: "ECDSA 256"},
		{name: "ed25519", der: makeCert(t, ed25519Key), want: "Ed25519"},
		{name: "mldsa 65", der: makeCert(t, mldsaKey), want: "ML-DSA-65"},
		{name: "invalid certificate", der: []byte("not a certificate"), want: "unknown"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			state := &tls.ConnectionState{
				HandshakeComplete: true,
				Version:           tls.VersionTLS13,
				CipherSuite:       tls.TLS_AES_128_GCM_SHA256,
				CurveID:           tls.X25519,
				LocalCertificate:  [][]byte{test.der},
			}
			result := Analyze(clienthello.Hello{}, state)

			if result.Negotiated == nil {
				t.Fatal("Negotiated = nil, want negotiated handshake")
			}
			if result.Negotiated.SignatureKeyType != test.want {
				t.Fatalf("Negotiated.SignatureKeyType = %q, want %q", result.Negotiated.SignatureKeyType, test.want)
			}
		})
	}
}
