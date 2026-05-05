module github.com/pqc-gateway/certmanager/acme

go 1.22

require (
	golang.org/x/crypto v0.21.0
	golang.org/x/net v0.23.0
	encoding/asn1 v0.0.0-00010101000000-000000000000
)

replace encoding/asn1 => golang.org/x/crypto v0.21.0
