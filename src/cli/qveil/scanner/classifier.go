// Package scanner implements `qveil scan` — the cryptographic asset
// scanner used to drive PQC migration prioritization.
package scanner

import "strings"

// Classification is the bucket each scanned endpoint falls into.
type Classification string

const (
	ClassPQCReady      Classification = "pqc_ready"
	ClassHybrid        Classification = "hybrid"
	ClassClassicalOnly Classification = "classical_only"
	ClassError         Classification = "error"
)

// pqcSigAlgos contains the textual markers we recognise as PQC.
var pqcSigAlgos = []string{
	"ML-DSA-44",
	"ML-DSA-65",
	"ML-DSA-87",
	"DILITHIUM",
	"FALCON",
	"SPHINCS",
}

// hybridGroups names KEX groups that are PQC+classical hybrids.
var hybridGroups = []string{
	"X25519MLKEM768",
	"X25519+ML-KEM-768",
	"P256+ML-KEM-768",
	"X25519Kyber768",
}

// pqcGroups names pure-PQC KEX groups.
var pqcGroups = []string{
	"ML-KEM-512",
	"ML-KEM-768",
	"ML-KEM-1024",
	"KYBER768",
	"KYBER1024",
}

// Classify maps a probe result to one of the four classifications.
//
// Logic, in priority order:
//
//	1. probe error                              → ClassError
//	2. ML-DSA cert OR pure-PQC group            → ClassPQCReady
//	3. hybrid group negotiated                  → ClassHybrid
//	4. anything else                            → ClassClassicalOnly
func Classify(p *ProbeResult) Classification {
	if p == nil || p.Error != "" {
		return ClassError
	}

	sigUp := strings.ToUpper(p.LeafSigAlgorithm)
	for _, m := range pqcSigAlgos {
		if strings.Contains(sigUp, m) {
			return ClassPQCReady
		}
	}

	groupUp := strings.ToUpper(p.NegotiatedGroup)
	for _, m := range pqcGroups {
		if strings.Contains(groupUp, strings.ToUpper(m)) {
			return ClassPQCReady
		}
	}
	for _, m := range hybridGroups {
		if strings.Contains(groupUp, strings.ToUpper(m)) {
			return ClassHybrid
		}
	}

	return ClassClassicalOnly
}
