package pqc

import (
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// PEM block type constants used by qveil. These are non-standard
// (X.509 OIDs for ML-DSA are still being assigned) but consistent
// across this CLI and the QVeil control plane.
const (
	PEMTypePrivate = "QVEIL ML-DSA PRIVATE KEY"
	PEMTypePublic  = "QVEIL ML-DSA PUBLIC KEY"
)

// EncodePrivatePEM marshals a private key to PEM with the algorithm
// recorded in the block headers.
func EncodePrivatePEM(kp *Keypair) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:    PEMTypePrivate,
		Headers: map[string]string{"Algorithm": kp.Algo},
		Bytes:   kp.PrivateKey,
	})
}

// EncodePublicPEM marshals a public key to PEM.
func EncodePublicPEM(kp *Keypair) []byte {
	return pem.EncodeToMemory(&pem.Block{
		Type:    PEMTypePublic,
		Headers: map[string]string{"Algorithm": kp.Algo},
		Bytes:   kp.PublicKey,
	})
}

// DecodePrivatePEM parses a private-key PEM block produced by EncodePrivatePEM.
func DecodePrivatePEM(raw []byte) (*Keypair, error) {
	return decodePEM(raw, PEMTypePrivate, true)
}

// DecodePublicPEM parses a public-key PEM block produced by EncodePublicPEM.
func DecodePublicPEM(raw []byte) (*Keypair, error) {
	return decodePEM(raw, PEMTypePublic, false)
}

func decodePEM(raw []byte, expectedType string, priv bool) (*Keypair, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	if !strings.EqualFold(block.Type, expectedType) {
		return nil, fmt.Errorf("expected PEM type %q, got %q", expectedType, block.Type)
	}
	algo := block.Headers["Algorithm"]
	if algo == "" {
		algo = AlgoMLDSA65
	}
	kp := &Keypair{Algo: algo}
	if priv {
		kp.PrivateKey = block.Bytes
		// Derive the matching public key so callers can sign+verify
		// using just the private PEM file.
		pubLen, _ := sizeFor(algo)
		kp.PublicKey = make([]byte, pubLen)
		derivePub(kp.PrivateKey, kp.PublicKey)
	} else {
		kp.PublicKey = block.Bytes
	}
	return kp, nil
}
