// Command qveil-cross-sign is a thin CLI over the crosssign package.
package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	crosssign "github.com/pqc-gateway/certmanager/cross-sign"
)

func main() {
	var (
		csrPath    = flag.String("csr", "", "path to subject CSR (PEM)")
		issuerCert = flag.String("issuer-cert", "", "path to issuer certificate (PEM)")
		issuerKey  = flag.String("issuer-key", "", "path to issuer private key (PEM)")
		out        = flag.String("out", "", "output certificate path (PEM)")
		notAfter   = flag.String("not-after", "", "RFC3339 NotAfter (default now+1y)")
		isCA       = flag.Bool("is-ca", true, "mark cross-signed cert as CA")
		pathLen    = flag.Int("path-len", 0, "BasicConstraints pathlen")
		sigAlgFlag = flag.String("signature-algorithm", "", "explicit signature algorithm name (e.g. SHA256-RSA, ML-DSA-65)")
	)
	flag.Parse()

	if *csrPath == "" || *issuerCert == "" || *issuerKey == "" || *out == "" {
		log.Fatalf("usage: %s --csr ... --issuer-cert ... --issuer-key ... --out ...", os.Args[0])
	}

	csrBytes, err := os.ReadFile(*csrPath)
	if err != nil {
		log.Fatalf("read csr: %v", err)
	}
	csr, err := crosssign.ParseCSR(csrBytes)
	if err != nil {
		log.Fatalf("parse csr: %v", err)
	}

	certBytes, err := os.ReadFile(*issuerCert)
	if err != nil {
		log.Fatalf("read issuer cert: %v", err)
	}
	cert, err := crosssign.ParseCertificate(certBytes)
	if err != nil {
		log.Fatalf("parse issuer cert: %v", err)
	}

	keyBytes, err := os.ReadFile(*issuerKey)
	if err != nil {
		log.Fatalf("read issuer key: %v", err)
	}
	signer, err := loadIssuerKey(keyBytes)
	if err != nil {
		log.Fatalf("load issuer key: %v", err)
	}

	req := &crosssign.CrossSignRequest{
		SubjectCSR:         csr,
		IssuerCert:         cert,
		IssuerKey:          signer,
		IsCA:               *isCA,
		PathLen:            *pathLen,
		SignatureAlgorithm: parseSigAlg(*sigAlgFlag),
	}
	if *notAfter != "" {
		t, err := time.Parse(time.RFC3339, *notAfter)
		if err != nil {
			log.Fatalf("parse not-after: %v", err)
		}
		req.NotAfter = t
	}

	der, err := crosssign.CrossSign(req)
	if err != nil {
		log.Fatalf("cross-sign: %v", err)
	}
	if err := os.WriteFile(*out, crosssign.PEMEncode(der), 0o600); err != nil {
		log.Fatalf("write output: %v", err)
	}
	fmt.Printf("wrote cross-signed certificate to %s\n", *out)
}

func parseSigAlg(s string) x509.SignatureAlgorithm {
	switch strings.ToUpper(strings.ReplaceAll(s, "_", "-")) {
	case "":
		return x509.UnknownSignatureAlgorithm
	case "SHA256-RSA", "SHA256WITHRSA":
		return x509.SHA256WithRSA
	case "SHA384-RSA", "SHA384WITHRSA":
		return x509.SHA384WithRSA
	case "SHA256-ECDSA", "ECDSA-SHA256":
		return x509.ECDSAWithSHA256
	case "SHA384-ECDSA", "ECDSA-SHA384":
		return x509.ECDSAWithSHA384
	case "ED25519":
		return x509.PureEd25519
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		// Stdlib doesn't define these constants yet; the issuer key must
		// implement crosssign.SignerWithAlg to surface the right OID. We
		// surface a sentinel here that the signer override picks up.
		return x509.UnknownSignatureAlgorithm
	default:
		return x509.UnknownSignatureAlgorithm
	}
}
