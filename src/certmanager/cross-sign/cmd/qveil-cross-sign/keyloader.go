package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// loadIssuerKey decodes a PEM-encoded private key. Supports the standard
// PKCS#8 / PKCS#1 / SEC1 / Ed25519 forms. PQC keys (ML-DSA) require an
// out-of-tree signer plugged in via the QVeil keystore — the CLI supports
// loading those by file path when built with the `pqckeys` build tag.
func loadIssuerKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block in issuer key")
	}
	switch block.Type {
	case "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(block.Bytes)
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		switch kk := k.(type) {
		case *rsa.PrivateKey:
			return kk, nil
		case *ecdsa.PrivateKey:
			return kk, nil
		case ed25519.PrivateKey:
			return kk, nil
		default:
			return nil, fmt.Errorf("unsupported PKCS#8 key type %T", k)
		}
	default:
		return nil, fmt.Errorf("unsupported PEM type %q (expected RSA/EC/PKCS#8 PRIVATE KEY)", block.Type)
	}
}
