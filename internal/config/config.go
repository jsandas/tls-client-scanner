package config

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
)

const DefaultAddress = "127.0.0.1:8443"

// Config contains runtime server settings.
type Config struct {
	Address  string
	CertFile string
	KeyFile  string
	// CertDir is a directory of certificate/private-key pairs. It is an
	// alternative to CertFile and KeyFile; the two modes are mutually
	// exclusive.
	CertDir string
}

// TLSConfig loads the server certificates and applies safe protocol defaults.
func (c Config) TLSConfig() (*tls.Config, error) {
	certificates, err := c.certificates()
	if err != nil {
		return nil, err
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: certificates,
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

// certificates resolves the configured certificate material: every pair found
// in CertDir, or the single pair named by CertFile and KeyFile.
func (c Config) certificates() ([]tls.Certificate, error) {
	if c.CertDir != "" {
		if c.CertFile != "" || c.KeyFile != "" {
			return nil, errors.New("-cert-dir cannot be combined with -cert and -key")
		}

		return certificatesFromDir(c.CertDir)
	}

	if c.CertFile == "" || c.KeyFile == "" {
		return nil, errors.New("no certificates configured: provide -cert-dir or both -cert and -key")
	}

	if _, err := os.Stat(c.CertFile); err != nil {
		return nil, fmt.Errorf("stat certificate: %w", err)
	}

	if _, err := os.Stat(c.KeyFile); err != nil {
		return nil, fmt.Errorf("stat private key: %w", err)
	}

	certificate, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS key pair: %w", err)
	}

	return []tls.Certificate{certificate}, nil
}
