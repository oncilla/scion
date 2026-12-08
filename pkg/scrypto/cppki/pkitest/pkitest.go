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

// Package pkitest creates control-plane PKI material (keys, certificates and
// TRCs) with ECDSA and ML-DSA keys for tests.
package pkitest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/cms/protocol"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

// TB is the subset of testing.TB used by this package.
type TB interface {
	Helper()
	Fatalf(format string, args ...any)
}

func must(t TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("%v", err)
	}
}

// Cert is a certificate with its private key.
type Cert struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

// GenKey generates a key for the signature algorithm.
func GenKey(t TB, algo asn1.ObjectIdentifier) crypto.Signer {
	t.Helper()
	k, err := NewKey(algo)
	must(t, err)
	return k
}

// NewKey generates a key for the signature algorithm.
func NewKey(algo asn1.ObjectIdentifier) (crypto.Signer, error) {
	switch {
	case algo.Equal(sigalg.ECDSAWithSHA256):
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case algo.Equal(sigalg.ECDSAWithSHA384):
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case algo.Equal(sigalg.ECDSAWithSHA512):
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case algo.Equal(sigalg.MLDSA44):
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case algo.Equal(sigalg.MLDSA65):
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case algo.Equal(sigalg.MLDSA87):
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return nil, serrors.New("unsupported algorithm", "oid", algo)
}

// Validity is the default validity used by the helpers.
func Validity(notBefore time.Time, d time.Duration) cppki.Validity {
	return cppki.Validity{NotBefore: notBefore.UTC().Truncate(time.Second),
		NotAfter: notBefore.UTC().Truncate(time.Second).Add(d)}
}

func serial() *big.Int {
	s, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return s
}

func name(ia addr.IA, cn string) pkix.Name {
	n := pkix.Name{CommonName: cn, Organization: []string{"pkitest"}}
	if !ia.IsZero() {
		n.ExtraNames = []pkix.AttributeTypeAndValue{{Type: cppki.OIDNameIA, Value: ia.String()}}
	}
	return n
}

func skid(t TB, pub crypto.PublicKey) []byte {
	t.Helper()
	id, err := cppki.SubjectKeyID(pub)
	must(t, err)
	return id
}

// RelatedCertificateExtension returns the RFC 9763 extension that points to
// the given certificate (SHA-256 hash over the DER encoding).
func RelatedCertificateExtension(t TB, related *x509.Certificate) pkix.Extension {
	t.Helper()
	sum := sha256.Sum256(related.Raw)
	v := struct {
		HashAlgorithm pkix.AlgorithmIdentifier
		HashValue     []byte
	}{
		HashAlgorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1},
		},
		HashValue: sum[:],
	}
	raw, err := asn1.Marshal(v)
	must(t, err)
	return pkix.Extension{Id: cppki.OIDExtensionRelatedCertificate, Value: raw}
}

// VotingOptions customizes voting certificates.
type VotingOptions struct {
	// Related is the anchor of the voting group, if any.
	Related *x509.Certificate
	// Extensions are added as is.
	Extensions []pkix.Extension
}

// Voting creates a self-signed voting certificate of the given type
// (cppki.Sensitive or cppki.Regular).
func Voting(t TB, typ cppki.CertType, algo asn1.ObjectIdentifier, ia addr.IA, cn string,
	validity cppki.Validity, opts VotingOptions) Cert {

	t.Helper()
	key := GenKey(t, algo)
	usage := cppki.OIDExtKeyUsageSensitive
	if typ == cppki.Regular {
		usage = cppki.OIDExtKeyUsageRegular
	}
	tmpl := &x509.Certificate{
		SerialNumber:       serial(),
		Subject:            name(ia, cn),
		NotBefore:          validity.NotBefore,
		NotAfter:           validity.NotAfter,
		SubjectKeyId:       skid(t, key.Public()),
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{usage},
		ExtraExtensions:    opts.Extensions,
	}
	if opts.Related != nil {
		tmpl.ExtraExtensions = append(tmpl.ExtraExtensions,
			RelatedCertificateExtension(t, opts.Related))
	}
	return create(t, tmpl, tmpl, key, key)
}

// Root creates a self-signed root certificate.
func Root(t TB, algo asn1.ObjectIdentifier, ia addr.IA, cn string,
	validity cppki.Validity) Cert {

	t.Helper()
	key := GenKey(t, algo)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               name(ia, cn),
		NotBefore:             validity.NotBefore,
		NotAfter:              validity.NotAfter,
		SubjectKeyId:          skid(t, key.Public()),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{cppki.OIDExtKeyUsageRoot},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	return create(t, tmpl, tmpl, key, key)
}

// CA creates a CA certificate issued by the root.
func CA(t TB, algo asn1.ObjectIdentifier, ia addr.IA, cn string, root Cert,
	validity cppki.Validity) Cert {

	t.Helper()
	key := GenKey(t, algo)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               name(ia, cn),
		NotBefore:             validity.NotBefore,
		NotAfter:              validity.NotAfter,
		SubjectKeyId:          skid(t, key.Public()),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	return create(t, tmpl, root.Cert, key, root.Key)
}

// AS creates an AS certificate issued by the CA.
func AS(t TB, algo asn1.ObjectIdentifier, ia addr.IA, cn string, ca Cert,
	validity cppki.Validity) Cert {

	t.Helper()
	key := GenKey(t, algo)
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      name(ia, cn),
		NotBefore:    validity.NotBefore,
		NotAfter:     validity.NotAfter,
		SubjectKeyId: skid(t, key.Public()),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping,
			x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	return create(t, tmpl, ca.Cert, key, ca.Key)
}

func create(t TB, tmpl, parent *x509.Certificate, key, parentKey crypto.Signer) Cert {
	t.Helper()
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	must(t, err)
	c, err := x509.ParseCertificate(raw)
	must(t, err)
	return Cert{Cert: c, Key: key}
}

// SignTRC encodes the TRC payload and signs it with the given certificates.
func SignTRC(t TB, trc cppki.TRC, signers ...Cert) cppki.SignedTRC {
	t.Helper()
	s, err := SignTRCErr(trc, signers...)
	must(t, err)
	return s
}

// SignTRCErr is SignTRC returning an error.
func SignTRCErr(trc cppki.TRC, signers ...Cert) (cppki.SignedTRC, error) {
	raw, err := EncodeSignedTRC(trc, signers...)
	if err != nil {
		return cppki.SignedTRC{}, err
	}
	return cppki.DecodeSignedTRC(raw)
}

// EncodeSignedTRC encodes the TRC payload and signs it with the given
// certificates. The payload is not validated.
func EncodeSignedTRC(trc cppki.TRC, signers ...Cert) ([]byte, error) {
	payload := trc.Raw
	if payload == nil {
		var err error
		if payload, err = trc.Encode(); err != nil {
			return nil, err
		}
	}
	eci, err := protocol.NewDataEncapsulatedContentInfo(payload)
	if err != nil {
		return nil, err
	}
	sd, err := protocol.NewSignedData(eci)
	if err != nil {
		return nil, err
	}
	for _, s := range signers {
		if err := sd.AddSignerInfo([]*x509.Certificate{s.Cert}, s.Key); err != nil {
			return nil, err
		}
	}
	sd.ClearCertificates()
	return sd.ContentInfoDER()
}

// Certs returns the certificates.
func Certs(cs ...Cert) []*x509.Certificate {
	r := make([]*x509.Certificate, 0, len(cs))
	for _, c := range cs {
		r = append(r, c.Cert)
	}
	return r
}
