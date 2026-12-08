// Copyright 2026 SCION Association
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package sigalg holds the table of signature algorithms SCION knows about.
//
// Algorithms are identified by the OID used in AlgorithmIdentifier.algorithm
// for signatures (RFC 5758 for ECDSA, RFC 9881 for ML-DSA). Every public key
// type maps to exactly one signature algorithm (see ForPublicKey), so that
// neither the hash nor the algorithm can be swapped for a given key.
//
// Verification is delegated to crypto/x509 (see Verify). Adding an algorithm
// therefore needs an entry in the table below, and a Go version whose
// crypto/x509 supports it.
package sigalg

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// Signature algorithm OIDs.
var (
	ECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	ECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	ECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	MLDSA44         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	MLDSA65         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	MLDSA87         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// Family groups algorithms by key type.
type Family int

const (
	FamilyUnknown Family = iota
	FamilyECDSA
	FamilyMLDSA
)

type details struct {
	oid    asn1.ObjectIdentifier
	name   string
	x509   x509.SignatureAlgorithm
	hash   crypto.Hash // pre-hash used when signing; 0 for pure signatures.
	family Family
}

var table = []details{
	{ECDSAWithSHA256, "ecdsa-with-SHA256", x509.ECDSAWithSHA256, crypto.SHA256, FamilyECDSA},
	{ECDSAWithSHA384, "ecdsa-with-SHA384", x509.ECDSAWithSHA384, crypto.SHA384, FamilyECDSA},
	{ECDSAWithSHA512, "ecdsa-with-SHA512", x509.ECDSAWithSHA512, crypto.SHA512, FamilyECDSA},
	{MLDSA44, "id-ml-dsa-44", x509.MLDSA44, 0, FamilyMLDSA},
	{MLDSA65, "id-ml-dsa-65", x509.MLDSA65, 0, FamilyMLDSA},
	{MLDSA87, "id-ml-dsa-87", x509.MLDSA87, 0, FamilyMLDSA},
}

func lookup(oid asn1.ObjectIdentifier) (details, bool) {
	for _, d := range table {
		if d.oid.Equal(oid) {
			return d, true
		}
	}
	return details{}, false
}

// Implemented returns all signature algorithms this implementation can
// verify. The returned slice is a copy.
func Implemented() []asn1.ObjectIdentifier {
	r := make([]asn1.ObjectIdentifier, 0, len(table))
	for _, d := range table {
		r = append(r, d.oid)
	}
	return r
}

// Known reports whether the algorithm is in the table.
func Known(oid asn1.ObjectIdentifier) bool {
	_, ok := lookup(oid)
	return ok
}

// Name returns a human readable name for the algorithm.
func Name(oid asn1.ObjectIdentifier) string {
	if d, ok := lookup(oid); ok {
		return d.name
	}
	return oid.String()
}

// Parse parses an algorithm given by name or as a dotted OID. Names are
// matched case-insensitively and may be either the ASN.1 name (e.g.
// "ecdsa-with-SHA384", "id-ml-dsa-65") or the short form ("ML-DSA-65").
// Dotted OIDs need not be known to this implementation.
func Parse(s string) (asn1.ObjectIdentifier, error) {
	for _, d := range table {
		short := strings.TrimPrefix(d.name, "id-")
		if strings.EqualFold(s, d.name) || strings.EqualFold(s, short) {
			return slices.Clone(d.oid), nil
		}
	}
	var oid asn1.ObjectIdentifier
	for part := range strings.SplitSeq(s, ".") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return nil, serrors.New("unknown signature algorithm", "input", s)
		}
		oid = append(oid, n)
	}
	if len(oid) < 2 {
		return nil, serrors.New("unknown signature algorithm", "input", s)
	}
	return oid, nil
}

// FamilyOf returns the algorithm family.
func FamilyOf(oid asn1.ObjectIdentifier) Family {
	d, _ := lookup(oid)
	return d.family
}

// Hash returns the pre-hash used by the algorithm. It is 0 for algorithms
// that sign the message directly (ML-DSA).
func Hash(oid asn1.ObjectIdentifier) (crypto.Hash, error) {
	d, ok := lookup(oid)
	if !ok {
		return 0, serrors.New("unknown signature algorithm", "oid", oid)
	}
	return d.hash, nil
}

// FromX509 maps an x509 signature algorithm to its OID.
func FromX509(a x509.SignatureAlgorithm) (asn1.ObjectIdentifier, bool) {
	for _, d := range table {
		if d.x509 == a {
			return d.oid, true
		}
	}
	return nil, false
}

// ToX509 maps an OID to the x509 signature algorithm.
func ToX509(oid asn1.ObjectIdentifier) (x509.SignatureAlgorithm, bool) {
	d, ok := lookup(oid)
	if !ok {
		return x509.UnknownSignatureAlgorithm, false
	}
	return d.x509, true
}

// ForPublicKey returns the one signature algorithm that is used with the
// given public key:
//
//	EC P-256  -> ecdsa-with-SHA256
//	EC P-384  -> ecdsa-with-SHA384
//	EC P-521  -> ecdsa-with-SHA512
//	ML-DSA-xx -> id-ml-dsa-xx
func ForPublicKey(pub crypto.PublicKey) (asn1.ObjectIdentifier, error) {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return ECDSAWithSHA256, nil
		case elliptic.P384():
			return ECDSAWithSHA384, nil
		case elliptic.P521():
			return ECDSAWithSHA512, nil
		default:
			return nil, serrors.New("unsupported ECDSA curve", "curve", k.Curve.Params().Name)
		}
	case *mldsa.PublicKey:
		switch k.Parameters() {
		case mldsa.MLDSA44():
			return MLDSA44, nil
		case mldsa.MLDSA65():
			return MLDSA65, nil
		case mldsa.MLDSA87():
			return MLDSA87, nil
		default:
			return nil, serrors.New("unsupported ML-DSA parameters",
				"params", k.Parameters().String())
		}
	default:
		return nil, serrors.New("unsupported public key type", "type", fmt.Sprintf("%T", pub))
	}
}

// ForCertificateKey returns the signature algorithm of the key certified by
// the certificate (SubjectPublicKeyInfo), see ForPublicKey.
func ForCertificateKey(c *x509.Certificate) (asn1.ObjectIdentifier, error) {
	return ForPublicKey(c.PublicKey)
}

// ForCertificateSignature returns the algorithm in the certificate's signature
// field, i.e., the algorithm of the issuer.
func ForCertificateSignature(c *x509.Certificate) (asn1.ObjectIdentifier, error) {
	oid, ok := FromX509(c.SignatureAlgorithm)
	if !ok {
		return nil, serrors.New("unsupported certificate signature algorithm",
			"algorithm", c.SignatureAlgorithm.String())
	}
	return oid, nil
}

// Sign signs message with signer using the algorithm. For pre-hash algorithms
// the message is hashed first.
func Sign(oid asn1.ObjectIdentifier, signer crypto.Signer, rand interface {
	Read([]byte) (int, error)
}, message []byte) ([]byte, error) {

	keyAlgo, err := ForPublicKey(signer.Public())
	if err != nil {
		return nil, err
	}
	if !keyAlgo.Equal(oid) {
		return nil, serrors.New("signature algorithm does not match key",
			"algorithm", Name(oid), "key_algorithm", Name(keyAlgo))
	}
	d, _ := lookup(oid)
	if d.hash == 0 {
		return signer.Sign(rand, message, crypto.Hash(0))
	}
	h := d.hash.New()
	h.Write(message)
	return signer.Sign(rand, h.Sum(nil), d.hash)
}

// Verify verifies signature over message with key using the algorithm. The
// algorithm must be the one that belongs to the key (see ForPublicKey). The
// actual verification is delegated to crypto/x509.
func Verify(oid asn1.ObjectIdentifier, key crypto.PublicKey, message, signature []byte) error {
	keyAlgo, err := ForPublicKey(key)
	if err != nil {
		return err
	}
	if !keyAlgo.Equal(oid) {
		return serrors.New("signature algorithm does not match key",
			"algorithm", Name(oid), "key_algorithm", Name(keyAlgo))
	}
	algo, ok := ToX509(oid)
	if !ok {
		return serrors.New("unknown signature algorithm", "oid", oid)
	}
	c := &x509.Certificate{PublicKey: key}
	return c.CheckSignature(algo, message, signature)
}

// Contains reports whether list contains oid.
func Contains(list []asn1.ObjectIdentifier, oid asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(list, oid.Equal)
}

// Marshal returns the DER encoding of the OID.
func Marshal(oid asn1.ObjectIdentifier) ([]byte, error) {
	return asn1.Marshal(oid)
}

// Unmarshal parses a DER encoded OID. Trailing data is rejected.
func Unmarshal(raw []byte) (asn1.ObjectIdentifier, error) {
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw, &oid)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, serrors.New("trailing data after OID")
	}
	return oid, nil
}
