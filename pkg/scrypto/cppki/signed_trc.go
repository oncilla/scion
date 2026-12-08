// Copyright 2020 Anapaya Systems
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

package cppki

import (
	"bytes"
	"cmp"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"

	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/cms/protocol"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

// SignedTRC represents the parsed signed TRC.
type SignedTRC struct {
	Raw         []byte
	TRC         TRC
	SignerInfos []protocol.SignerInfo
}

// SignedTRCs represents a list of parsed signed TRC.
type SignedTRCs []SignedTRC

// DecodeSignedTRC parses the signed TRC.
func DecodeSignedTRC(raw []byte) (SignedTRC, error) {
	ci, err := protocol.ParseContentInfo(raw)
	if err != nil {
		return SignedTRC{}, serrors.Wrap("error parsing ContentInfo", err)
	}
	sd, err := ci.SignedDataContent()
	if err != nil {
		return SignedTRC{}, serrors.Wrap("error parsing SignedData", err)
	}
	if sd.Version != 1 {
		return SignedTRC{}, serrors.New("unsupported SignedData version", "version", 1)
	}
	if !sd.EncapContentInfo.IsTypeData() {
		return SignedTRC{}, serrors.Wrap("unsupported EncapContentInfo type", err,
			"type", sd.EncapContentInfo.EContentType)

	}
	praw, err := sd.EncapContentInfo.EContentValue()
	if err != nil {
		return SignedTRC{}, serrors.Wrap("error reading raw payload", err)
	}
	trc, err := DecodeTRC(praw)
	if err != nil {
		return SignedTRC{}, serrors.Wrap("error parsing TRC payload", err)
	}
	return SignedTRC{Raw: raw, TRC: trc, SignerInfos: sd.SignerInfos}, nil
}

// Encode encodes the signed TRC as CMS signed message in ASN.1 DER format.
func (s *SignedTRC) Encode() ([]byte, error) {
	payload, err := s.TRC.Encode()
	if err != nil {
		return nil, err
	}
	eci, err := protocol.NewDataEncapsulatedContentInfo(payload)
	if err != nil {
		return nil, err
	}
	sd := protocol.SignedData{
		Version:          1,
		EncapContentInfo: eci,
		SignerInfos:      s.SignerInfos,
	}
	for _, info := range s.SignerInfos {
		sd.AddDigestAlgorithm(info.DigestAlgorithm)
	}
	return sd.ContentInfoDER()
}

// VerifyOption configures TRC verification.
type VerifyOption func(*verifyOptions)

type verifyOptions struct {
	supported []asn1.ObjectIdentifier
}

// WithSupportedAlgorithms sets the signature algorithms the relying party
// supports. By default, all algorithms implemented in sigalg are supported.
// This is mainly useful for testing the behavior of relying parties that do
// not support some algorithm.
func WithSupportedAlgorithms(algos ...asn1.ObjectIdentifier) VerifyOption {
	return func(o *verifyOptions) {
		o.supported = algos
	}
}

// Verify verifies the signatures on a signed TRC. In case of a base TRC, the
// predecessor must be nil. In case of a non-base TRC, the predecessor must not
// be nil.
//
// Verifying base TRC: When verifying the base TRC, it is checked that the TRC
// payload is valid, and that all voting certificates have signed the TRC.
//
// Verifying non-base TRC: When verifying a non-base TRC, it is checked that the
// TRC payload is valid. Based on the predecessor TRC, the update is classified
// as regular update, or sensitive update. There are different sets of rules
// that need to be checked based on the update type.
//
// Signature algorithm policy: The TRC is rejected if the relying party does
// not support every algorithm in its required list. For each expected signer,
// the algorithm is looked up in the applicable policy: votes and root
// acknowledgments use the policy of the predecessor, proof-of-possession
// signatures of new voting certificates use the policy of the TRC itself. A
// signature with a required algorithm is always verified, one with an
// optional algorithm is verified if the algorithm is supported, and skipped
// otherwise. A failed signature is never skipped.
//
// TRCs that use none of the new features (signatureAlgorithms,
// signatureSuites, RelatedCertificate extensions), and whose predecessor does
// not either, are verified exactly as before.
func (s *SignedTRC) Verify(predecessor *TRC, opts ...VerifyOption) error {
	o := verifyOptions{supported: sigalg.Implemented()}
	for _, opt := range opts {
		opt(&o)
	}
	for _, algo := range s.TRC.AlgorithmPolicy().Required {
		if !sigalg.Contains(o.supported, algo) {
			return serrors.JoinNoStack(ErrUnsupportedRequired, nil, "algorithm", sigalg.Name(algo))
		}
	}
	if !s.TRC.ID.IsBase() {
		return s.verifyUpdate(predecessor, o)
	}
	if predecessor != nil {
		return serrors.New("predecessor must be nil for base TRC")
	}
	return s.verifyBase(o)
}

func (s *SignedTRC) verifyBase(o verifyOptions) error {
	if err := s.TRC.Validate(); err != nil {
		return err
	}
	certs, err := classifyCerts(s.TRC.Certificates)
	if err != nil {
		return err
	}
	signers := expectedSigners{
		strict: s.TRC.usesNewRules(),
	}
	signers.add(detectNewVoters(classified{}, certs), s.TRC.AlgorithmPolicy())
	if !signers.strict {
		if err := s.verifyAllLegacy(signers.certs()); err != nil {
			return serrors.Wrap("verifying signatures for new voters", err)
		}
		return nil
	}
	if err := s.verifyAll(signers, o); err != nil {
		return serrors.Wrap("verifying signatures for new voters", err)
	}
	return nil
}

func (s *SignedTRC) verifyUpdate(predecessor *TRC, o verifyOptions) error {
	update, err := s.TRC.ValidateUpdate(predecessor)
	if err != nil {
		return err
	}
	signers := expectedSigners{
		strict: s.TRC.usesNewRules() || predecessor.usesNewRules(),
	}
	if !signers.strict {
		if err := s.verifyAllLegacy(update.NewVoters); err != nil {
			return serrors.Wrap("verifying signatures by new voters", err, "type", update.Type)
		}
		if err := s.verifyAllLegacy(update.RootAcknowledgments); err != nil {
			return serrors.Wrap("verifying root acknowledgments", err, "type", update.Type)
		}
		if err := s.verifyAllLegacy(update.Votes); err != nil {
			return serrors.Wrap("verifying votes", err, "type", update.Type)
		}
		return nil
	}
	// Proof of possession uses the policy of the updated TRC, votes and
	// root acknowledgments the one of the predecessor.
	signers.add(update.NewVoters, s.TRC.AlgorithmPolicy())
	signers.add(update.RootAcknowledgments, predecessor.AlgorithmPolicy())
	signers.add(update.Votes, predecessor.AlgorithmPolicy())
	if err := s.verifyAll(signers, o); err != nil {
		return serrors.Wrap("verifying signatures", err, "type", update.Type)
	}
	return nil
}

type expectedSigner struct {
	cert   *x509.Certificate
	policy SignatureAlgorithmPolicy
}

type expectedSigners struct {
	// strict enables the rules of the new TRC verification: every expected
	// signer has exactly one SignerInfo, no SignerInfo belongs to anyone
	// else, and the SignerInfo algorithm matches the certificate (ALG-3).
	strict  bool
	signers []expectedSigner
}

func (e *expectedSigners) add(certs []*x509.Certificate, p SignatureAlgorithmPolicy) {
	for _, c := range certs {
		e.signers = append(e.signers, expectedSigner{cert: c, policy: p})
	}
}

func (e *expectedSigners) certs() []*x509.Certificate {
	r := make([]*x509.Certificate, 0, len(e.signers))
	for _, s := range e.signers {
		r = append(r, s.cert)
	}
	return r
}

// verifyAll searches the signer info for all expected signers and verifies
// them. If a certificate does not have a corresponding signer info, it is an
// error.
func (s *SignedTRC) verifyAll(signers expectedSigners, o verifyOptions) error {
	certs := signers.certs()
	policyOf := func(c *x509.Certificate) SignatureAlgorithmPolicy {
		idx := slices.IndexFunc(signers.signers, func(e expectedSigner) bool {
			return e.cert == c
		})
		return signers.signers[idx].policy
	}
	count := make(map[*x509.Certificate]int, len(certs))
	matched := make([]*x509.Certificate, len(s.SignerInfos))
	verified := make([]bool, len(s.SignerInfos))
	for i, si := range s.SignerInfos {
		candidates := findAllCertificates(si, certs)
		switch len(candidates) {
		case 0:
			return serrors.New("signer info by unexpected signer", "index", i)
		case 1:
			matched[i] = candidates[0]
		default:
			// Several expected signers share issuer and serial number, e.g.,
			// a renewed voting certificate and its predecessor. Assign the
			// signer info to the candidate whose key verifies it.
			for _, c := range candidates {
				if count[c] > 0 {
					continue
				}
				if err := s.verifySignerInfo(c, si); err == nil {
					matched[i], verified[i] = c, true
					break
				}
			}
			if matched[i] == nil {
				return serrors.New("ambiguous signer info does not verify for any candidate",
					"index", i)
			}
		}
		count[matched[i]]++
	}
	var missing, dup []string
	for _, c := range certs {
		switch count[c] {
		case 0:
			missing = append(missing, c.Subject.CommonName)
		case 1:
		default:
			dup = append(dup, c.Subject.CommonName)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return serrors.New("missing signatures", "missing", missing)
	}
	if len(dup) > 0 {
		slices.Sort(dup)
		return serrors.New("several signatures by same signer", "signers", dup)
	}
	for i, si := range s.SignerInfos {
		cert := matched[i]
		policy := policyOf(cert)
		algo, err := sigalg.ForCertificateSignature(cert)
		if err != nil {
			return err
		}
		// ALG-3: the SignerInfo algorithm must be the certificate's algorithm.
		if !si.SignatureAlgorithm.Algorithm.Equal(algo) {
			return serrors.New("signer info algorithm does not match certificate",
				"signer_info", si.SignatureAlgorithm.Algorithm, "certificate", sigalg.Name(algo),
				"signer", cert.Subject.CommonName)
		}
		switch {
		case policy.IsRequired(algo):
		case policy.IsOptional(algo):
			if !sigalg.Contains(o.supported, algo) {
				// Optional and not supported: skip.
				continue
			}
		default:
			return serrors.New("signer algorithm not in applicable policy",
				"signer", cert.Subject.CommonName, "algorithm", sigalg.Name(algo))
		}
		if !sigalg.Contains(o.supported, algo) {
			return serrors.JoinNoStack(ErrUnsupportedRequired, nil, "algorithm", sigalg.Name(algo))
		}
		if verified[i] {
			continue
		}
		if err := s.verifySignerInfo(cert, si); err != nil {
			return serrors.Wrap("verifying signature", err, "signer", cert.Subject.CommonName,
				"algorithm", sigalg.Name(algo))
		}
	}
	return nil
}

// findAllCertificates returns all certificates the signer info's SID matches.
func findAllCertificates(si protocol.SignerInfo, certs []*x509.Certificate) []*x509.Certificate {
	var r []*x509.Certificate
	rest := certs
	for len(rest) > 0 {
		c, err := si.FindCertificate(rest)
		if err != nil {
			break
		}
		r = append(r, c)
		idx := slices.Index(rest, c)
		rest = rest[idx+1:]
	}
	return r
}

// verifyAllLegacy is the verification for TRCs without any of the new
// features.
func (s *SignedTRC) verifyAllLegacy(certs []*x509.Certificate) error {
	seen := make(map[*x509.Certificate]struct{}, len(certs))
	for _, si := range s.SignerInfos {
		cert, err := si.FindCertificate(certs)
		if errors.Is(err, protocol.ErrNoCertificate) {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.verifySignerInfo(cert, si); err != nil {
			return err
		}
		seen[cert] = struct{}{}
	}
	if len(seen) != len(certs) {
		names := make([]string, 0, len(certs)-len(seen))
		for _, cert := range certs {
			if _, ok := seen[cert]; !ok {
				names = append(names, cert.Subject.CommonName)
			}
		}
		slices.Sort(names)
		return serrors.New("missing signatures", "missing", names)
	}
	return nil
}

// IsZero reports whether this TRC is empty.
func (s *SignedTRC) IsZero() bool {
	return len(s.Raw) == 0 &&
		s.TRC.IsZero() &&
		len(s.SignerInfos) == 0
}

// verifySignerInfo verifies the singer information. The provided certificate is
// trusted and authenticates the public key for the private key that signed the
// signer info.
func (s *SignedTRC) verifySignerInfo(cert *x509.Certificate, si protocol.SignerInfo) error {
	hash, err := si.Hash()
	if err != nil {
		return err
	}
	attrDigest, err := si.GetMessageDigestAttribute()
	if err != nil {
		return err
	}
	actualDigest := hash.New()
	actualDigest.Write(s.TRC.Raw)
	if !bytes.Equal(attrDigest, actualDigest.Sum(nil)) {
		return serrors.New("message digest does not match")
	}
	sigInput, err := si.SignedAttrs.MarshaledForVerifying()
	if err != nil {
		return err
	}
	algo := si.X509SignatureAlgorithm()
	if err := cert.CheckSignature(algo, sigInput, si.Signature); err != nil {
		return err
	}
	return nil
}

// Len returns the number of SignedTRCs.
func (t SignedTRCs) Len() int {
	return len(t)
}

// Less returns if SignedTRC[i] is less than SignedTRC[j] based on isd > base > serial
func (t SignedTRCs) Less(i, j int) bool {
	a, b := t[i].TRC, t[j].TRC
	return cmp.Or(
		cmp.Compare(a.ID.ISD, b.ID.ISD),
		cmp.Compare(a.ID.Base, b.ID.Base),
		cmp.Compare(a.ID.Serial, b.ID.Serial),
		bytes.Compare(a.Raw, b.Raw),
	) < 0
}

// Swap swaps the two elements of SignedTRCs
func (t SignedTRCs) Swap(i, j int) {
	t[i], t[j] = t[j], t[i]
}
