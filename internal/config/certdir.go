package config

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// candidateCertificate is a certificate block discovered in a directory.
type candidateCertificate struct {
	path      string
	leaf      *x509.Certificate
	chain     [][]byte
	publicKey []byte
}

// candidatePrivateKey is a private-key block discovered in a directory.
type candidatePrivateKey struct {
	path      string
	key       crypto.Signer
	publicKey []byte
}

// certificatesFromDir loads every certificate/private-key pair found in dir.
//
// Pairs are discovered by comparing public keys rather than file names, so a
// certificate and its key may live in separate files with unrelated names or
// be bundled in a single PEM file. Files without PEM certificate or
// private-key blocks are ignored and subdirectories are not scanned. Every
// private key must match a certificate in the same directory; certificates
// without a matching key are skipped with a log message.
//
// Pairs are returned in file-name order, which becomes the preference order
// when several certificates are compatible with a client.
func certificatesFromDir(dir string) ([]tls.Certificate, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read certificate directory: %w", err)
	}

	var certificates []*candidateCertificate
	var privateKeys []*candidatePrivateKey

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		path := filepath.Join(dir, entry.Name())
		contents, err := os.ReadFile(path) // #nosec G304 -- dir is an operator-supplied CLI flag and entry.Name() comes from os.ReadDir
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", path, err)
		}

		foundCertificates, foundPrivateKeys, err := readPEMBlocks(path, contents)
		if err != nil {
			return nil, err
		}

		certificates = append(certificates, foundCertificates...)
		privateKeys = append(privateKeys, foundPrivateKeys...)
	}

	switch {
	case len(certificates) == 0 && len(privateKeys) == 0:
		return nil, fmt.Errorf("no certificate or private-key PEM blocks found in %s", dir)
	case len(privateKeys) == 0:
		return nil, fmt.Errorf("no private keys found in %s", dir)
	}

	paired := make([]tls.Certificate, 0, len(privateKeys))
	matched := make([]bool, len(certificates))

	for _, privateKey := range privateKeys {
		index := slices.IndexFunc(certificates, func(candidate *candidateCertificate) bool {
			return bytes.Equal(candidate.publicKey, privateKey.publicKey)
		})
		if index < 0 {
			return nil, fmt.Errorf("no certificate in %s matches the private key in %s", dir, privateKey.path)
		}

		matched[index] = true
		paired = append(paired, tls.Certificate{
			Certificate: certificates[index].chain,
			PrivateKey:  privateKey.key,
			Leaf:        certificates[index].leaf,
		})
	}

	for index, certificate := range certificates {
		if !matched[index] {
			log.Printf("skipping %s: no matching private key", certificate.path)
		}
	}

	return paired, nil
}

// readPEMBlocks extracts the certificate and private-key blocks of one file.
// Certificates keep their position in the file so a key always pairs with the
// certificate it belongs to while later blocks remain part of the chain.
func readPEMBlocks(path string, contents []byte) ([]*candidateCertificate, []*candidatePrivateKey, error) {
	var certificateDERs [][]byte
	var leaves []*x509.Certificate
	var privateKeys []*candidatePrivateKey

	rest := contents
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining

		switch {
		case block.Type == "CERTIFICATE":
			leaf, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("parse certificate in %s: %w", path, err)
			}

			certificateDERs = append(certificateDERs, block.Bytes)
			leaves = append(leaves, leaf)
		case block.Type == "ENCRYPTED PRIVATE KEY":
			return nil, nil, fmt.Errorf("encrypted private key in %s is not supported", path)
		case strings.HasSuffix(block.Type, "PRIVATE KEY"):
			key, err := parsePrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, fmt.Errorf("parse private key in %s: %w", path, err)
			}

			publicKey, err := x509.MarshalPKIXPublicKey(key.Public())
			if err != nil {
				return nil, nil, fmt.Errorf("derive public key of private key in %s: %w", path, err)
			}

			privateKeys = append(privateKeys, &candidatePrivateKey{
				path:      path,
				key:       key,
				publicKey: publicKey,
			})
		}
	}

	certificates := make([]*candidateCertificate, 0, len(leaves))
	for index, leaf := range leaves {
		publicKey, err := x509.MarshalPKIXPublicKey(leaf.PublicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("derive public key of certificate in %s: %w", path, err)
		}

		certificates = append(certificates, &candidateCertificate{
			path:      path,
			leaf:      leaf,
			chain:     certificateDERs[index:],
			publicKey: publicKey,
		})
	}

	return certificates, privateKeys, nil
}

// parsePrivateKey parses a DER-encoded PKCS#8, PKCS#1, or SEC1 private key.
func parsePrivateKey(der []byte) (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		pkcs8Err := err

		if key, err = x509.ParsePKCS1PrivateKey(der); err != nil {
			if key, err = x509.ParseECPrivateKey(der); err != nil {
				return nil, pkcs8Err
			}
		}
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported private key type %T", key)
	}

	return signer, nil
}
