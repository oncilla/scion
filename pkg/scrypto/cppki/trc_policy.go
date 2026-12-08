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

package cppki

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"

	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

// Errors for the signature algorithm policy and the voting groups.
var (
	// ErrInvalidPolicy indicates that the signatureAlgorithms field is
	// malformed (ALG-1).
	ErrInvalidPolicy = serrors.New("invalid signature algorithm policy")
	// ErrInvalidSuites indicates that the signatureSuites field is malformed
	// (SUITE-1, SUITE-3).
	ErrInvalidSuites = serrors.New("invalid signature suites")
	// ErrAlgorithmNotAllowed indicates a certificate whose algorithm is not in
	// the TRC policy (ALG-2).
	ErrAlgorithmNotAllowed = serrors.New("certificate algorithm not in TRC policy")
	// ErrInvalidGroup indicates a violation of the voting group rules
	// (GRP-1, GRP-2, GRP-3/SUITE-5).
	ErrInvalidGroup = serrors.New("invalid voting group")
	// ErrMissingSuiteRoot indicates that a suite has no root certificate
	// (SUITE-7).
	ErrMissingSuiteRoot = serrors.New("no root certificate for suite")
	// ErrUnsupportedRequired indicates that the relying party does not support
	// a required algorithm of the TRC.
	ErrUnsupportedRequired = serrors.New("required signature algorithm not supported")
)

// OIDExtensionRelatedCertificate is the RelatedCertificate extension of
// RFC 9763.
var OIDExtensionRelatedCertificate = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 36}

const maxPolicyEntries = 64

// relatedCertHashes are the hash algorithms supported in the RelatedCertificate
// extension.
var relatedCertHashes = map[string]crypto.Hash{
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
	"2.16.840.1.101.3.4.2.3": crypto.SHA512,
}

// SignatureAlgorithmPolicy is the signatureAlgorithms field of the TRC. The
// two lists are disjoint, and Required is not empty.
type SignatureAlgorithmPolicy struct {
	Required []asn1.ObjectIdentifier
	Optional []asn1.ObjectIdentifier
}

// SignatureSuite is a set of interchangeable signature algorithms: "any one
// of".
type SignatureSuite []asn1.ObjectIdentifier

// Contains reports whether the suite contains the algorithm.
func (s SignatureSuite) Contains(oid asn1.ObjectIdentifier) bool {
	return sigalg.Contains(s, oid)
}

// DefaultSignatureAlgorithmPolicy is the policy that applies if the TRC has
// no signatureAlgorithms field: ECDSA on all three NIST curves is required.
func DefaultSignatureAlgorithmPolicy() SignatureAlgorithmPolicy {
	return SignatureAlgorithmPolicy{
		Required: []asn1.ObjectIdentifier{
			sigalg.ECDSAWithSHA256, sigalg.ECDSAWithSHA384, sigalg.ECDSAWithSHA512,
		},
	}
}

// IsRequired reports whether the algorithm is in the required list.
func (p SignatureAlgorithmPolicy) IsRequired(oid asn1.ObjectIdentifier) bool {
	return sigalg.Contains(p.Required, oid)
}

// IsOptional reports whether the algorithm is in the optional list.
func (p SignatureAlgorithmPolicy) IsOptional(oid asn1.ObjectIdentifier) bool {
	return sigalg.Contains(p.Optional, oid)
}

// Allows reports whether the algorithm is in either list.
func (p SignatureAlgorithmPolicy) Allows(oid asn1.ObjectIdentifier) bool {
	return p.IsRequired(oid) || p.IsOptional(oid)
}

// Validate checks ALG-1.
func (p SignatureAlgorithmPolicy) Validate() error {
	if len(p.Required) == 0 {
		return serrors.JoinNoStack(ErrInvalidPolicy, nil, "reason", "required list empty")
	}
	if len(p.Required) > maxPolicyEntries || len(p.Optional) > maxPolicyEntries {
		return serrors.JoinNoStack(ErrInvalidPolicy, nil, "reason", "too many entries")
	}
	all := slices.Concat(p.Required, p.Optional)
	for i, a := range all {
		if slices.ContainsFunc(all[i+1:], a.Equal) {
			return serrors.JoinNoStack(ErrInvalidPolicy, nil,
				"reason", "duplicate algorithm", "algorithm", a)
		}
	}
	return nil
}

// AlgorithmPolicy returns the effective signature algorithm policy of the TRC:
// the signatureAlgorithms field, or the default policy if it is absent.
func (trc *TRC) AlgorithmPolicy() SignatureAlgorithmPolicy {
	if trc.SignatureAlgorithms != nil {
		return *trc.SignatureAlgorithms
	}
	return DefaultSignatureAlgorithmPolicy()
}

// Suites returns the effective signature suites of the TRC: the
// signatureSuites field, or a single suite made of the required list if the
// field is absent (SUITE-4).
func (trc *TRC) Suites() []SignatureSuite {
	if len(trc.SignatureSuites) > 0 {
		return trc.SignatureSuites
	}
	return []SignatureSuite{SignatureSuite(trc.AlgorithmPolicy().Required)}
}

// HasAlgorithmPolicy reports whether the TRC carries an explicit
// signatureAlgorithms field.
func (trc *TRC) HasAlgorithmPolicy() bool {
	return trc.SignatureAlgorithms != nil
}

// OnlyECDSA reports whether every certificate in the TRC has an ECDSA key and
// an ECDSA signature. The newest such TRC of an ISD is TRC N, the last TRC
// that draft-15 relying parties can verify; signers reference it in their key
// IDs while it is valid (see private/trust).
func (trc *TRC) OnlyECDSA() bool {
	for _, c := range trc.Certificates {
		if c.PublicKeyAlgorithm != x509.ECDSA {
			return false
		}
		switch c.SignatureAlgorithm {
		case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		default:
			return false
		}
	}
	return true
}

// usesNewRules reports whether the TRC uses any of the new features: an
// explicit policy, explicit suites, or voting groups. TRCs that do not use
// them are verified exactly as before.
func (trc *TRC) usesNewRules() bool {
	if trc == nil {
		return false
	}
	if trc.SignatureAlgorithms != nil || trc.SignatureSuites != nil {
		return true
	}
	for _, c := range trc.Certificates {
		if _, ok := oidInExtensions(OIDExtensionRelatedCertificate, c.Extensions); ok {
			return true
		}
	}
	return false
}

func (trc *TRC) validatePolicy() error {
	policy := trc.AlgorithmPolicy()
	if trc.SignatureAlgorithms != nil {
		if err := policy.Validate(); err != nil {
			return err
		}
	}
	// SUITE-1, SUITE-3.
	if trc.SignatureSuites != nil && len(trc.SignatureSuites) == 0 {
		return serrors.JoinNoStack(ErrInvalidSuites, nil, "reason", "empty suite list")
	}
	for i, suite := range trc.SignatureSuites {
		if len(suite) == 0 {
			return serrors.JoinNoStack(ErrInvalidSuites, nil, "reason", "empty suite", "suite", i)
		}
		for j, a := range suite {
			if !policy.Allows(a) {
				return serrors.JoinNoStack(ErrInvalidSuites, nil,
					"reason", "algorithm not in policy (SUITE-1)", "suite", i, "algorithm", a)
			}
			if i == 0 && !policy.IsRequired(a) {
				return serrors.JoinNoStack(ErrInvalidSuites, nil,
					"reason", "first suite contains non-required algorithm (SUITE-3)",
					"algorithm", a)
			}
			if slices.ContainsFunc(suite[j+1:], a.Equal) {
				return serrors.JoinNoStack(ErrInvalidSuites, nil,
					"reason", "duplicate algorithm in suite", "suite", i, "algorithm", a)
			}
		}
	}
	// ALG-2: the algorithm of every certificate is in the policy.
	for i, cert := range trc.Certificates {
		algo, err := sigalg.ForCertificateSignature(cert)
		if err != nil {
			return serrors.JoinNoStack(ErrAlgorithmNotAllowed, err, "index", i)
		}
		if !policy.Allows(algo) {
			return serrors.JoinNoStack(ErrAlgorithmNotAllowed, nil,
				"index", i, "algorithm", sigalg.Name(algo))
		}
	}
	return nil
}

// relatedCertificate is the RelatedCertificate extension value (RFC 9763).
type relatedCertificate struct {
	HashAlgorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	HashValue []byte
}

// NewRelatedCertificateExtension returns the non-critical RFC 9763
// RelatedCertificate extension that points to the given certificate. The hash
// is crypto.SHA256, crypto.SHA384 or crypto.SHA512.
func NewRelatedCertificateExtension(
	related *x509.Certificate,
	hash crypto.Hash,
) (pkix.Extension, error) {
	oid, ok := map[crypto.Hash]asn1.ObjectIdentifier{
		crypto.SHA256: {2, 16, 840, 1, 101, 3, 4, 2, 1},
		crypto.SHA384: {2, 16, 840, 1, 101, 3, 4, 2, 2},
		crypto.SHA512: {2, 16, 840, 1, 101, 3, 4, 2, 3},
	}[hash]
	if !ok {
		return pkix.Extension{}, serrors.New("unsupported hash", "hash", hash)
	}
	h := hash.New()
	h.Write(related.Raw)
	var rc relatedCertificate
	rc.HashAlgorithm.Algorithm = oid
	rc.HashValue = h.Sum(nil)
	raw, err := asn1.Marshal(rc)
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: OIDExtensionRelatedCertificate, Value: raw}, nil
}

// relatedCertificateExt returns the RelatedCertificate extension of the
// certificate, if present.
func relatedCertificateExt(c *x509.Certificate) (*relatedCertificate, bool, error) {
	ext, ok := oidInExtensions(OIDExtensionRelatedCertificate, c.Extensions)
	if !ok {
		return nil, false, nil
	}
	if ext.Critical {
		return nil, true, serrors.New("RelatedCertificate extension marked critical")
	}
	var rc relatedCertificate
	rest, err := asn1.Unmarshal(ext.Value, &rc)
	if err != nil {
		return nil, true, serrors.Wrap("parsing RelatedCertificate extension", err)
	}
	if len(rest) != 0 {
		return nil, true, serrors.New("trailing data in RelatedCertificate extension")
	}
	if _, ok := relatedCertHashes[rc.HashAlgorithm.Algorithm.String()]; !ok {
		return nil, true, serrors.New("unsupported RelatedCertificate hash algorithm",
			"algorithm", rc.HashAlgorithm.Algorithm)
	}
	return &rc, true, nil
}

// VotingGroups maps every voting certificate index to the index of its group's
// anchor. The groups are validated according to GRP-1 and GRP-2.
type VotingGroups map[int]int

// Members returns the certificate indices of the group the certificate at
// index idx belongs to. The result is sorted.
func (g VotingGroups) Members(idx int) []int {
	anchor, ok := g[idx]
	if !ok {
		return nil
	}
	var members []int
	for i, a := range g {
		if a == anchor {
			members = append(members, i)
		}
	}
	slices.Sort(members)
	return members
}

// Anchors returns the anchors of all groups whose certificates are in the
// given index set.
func (g VotingGroups) count(indices map[int]*x509.Certificate) int {
	anchors := map[int]struct{}{}
	for i := range indices {
		anchors[g[i]] = struct{}{}
	}
	return len(anchors)
}

// VotingGroups computes and validates the voting groups of the TRC (GRP-1,
// GRP-2). Root certificates are ignored, a RelatedCertificate extension in a
// root certificate has no meaning.
func (trc *TRC) VotingGroups() (VotingGroups, error) {
	cl, err := classifyCerts(trc.Certificates)
	if err != nil {
		return nil, err
	}
	return trc.votingGroups(cl)
}

func (trc *TRC) votingGroups(cl classified) (VotingGroups, error) {
	groups := VotingGroups{}
	pointsTo := map[int]int{}
	for _, m := range []certMap{cl.Sensitive, cl.Regular} {
		for idx, cert := range m {
			rc, ok, err := relatedCertificateExt(cert)
			if err != nil {
				return nil, serrors.JoinNoStack(ErrInvalidGroup, err, "index", idx)
			}
			if !ok {
				continue
			}
			hash := relatedCertHashes[rc.HashAlgorithm.Algorithm.String()]
			target := -1
			for j, other := range trc.Certificates {
				h := hash.New()
				h.Write(other.Raw)
				if !slices.Equal(h.Sum(nil), rc.HashValue) {
					continue
				}
				if target != -1 {
					return nil, serrors.JoinNoStack(ErrInvalidGroup, nil,
						"reason", "RelatedCertificate matches several certificates (GRP-1)",
						"index", idx)
				}
				target = j
			}
			if target == -1 {
				return nil, serrors.JoinNoStack(ErrInvalidGroup, nil,
					"reason", "RelatedCertificate matches no certificate (GRP-1)", "index", idx)
			}
			if target == idx {
				return nil, serrors.JoinNoStack(ErrInvalidGroup, nil,
					"reason", "RelatedCertificate points to itself", "index", idx)
			}
			if _, sameType := m[target]; !sameType {
				return nil, serrors.JoinNoStack(ErrInvalidGroup, nil,
					"reason", "RelatedCertificate points to certificate of other type (GRP-1)",
					"index", idx, "target", target)
			}
			pointsTo[idx] = target
		}
	}
	for idx, target := range pointsTo {
		if _, ok := pointsTo[target]; ok {
			return nil, serrors.JoinNoStack(ErrInvalidGroup, nil,
				"reason", "anchor carries a RelatedCertificate extension (GRP-2)",
				"index", idx, "anchor", target)
		}
	}
	for _, m := range []certMap{cl.Sensitive, cl.Regular} {
		for idx := range m {
			if target, ok := pointsTo[idx]; ok {
				groups[idx] = target
			} else {
				groups[idx] = idx
			}
		}
	}
	return groups, nil
}

// validateGroups checks GRP-1, GRP-2, SUITE-5 (which is GRP-3 when the TRC has
// no signatureSuites field) and the quorum rule.
func (trc *TRC) validateGroups(cl classified) (VotingGroups, error) {
	groups, err := trc.votingGroups(cl)
	if err != nil {
		return nil, err
	}
	suites := trc.Suites()
	for _, m := range []certMap{cl.Sensitive, cl.Regular} {
		checked := map[int]struct{}{}
		for idx := range m {
			anchor := groups[idx]
			if _, ok := checked[anchor]; ok {
				continue
			}
			checked[anchor] = struct{}{}
			members := groups.Members(idx)
			for si, suite := range suites {
				covered := slices.ContainsFunc(members, func(i int) bool {
					algo, err := sigalg.ForCertificateSignature(trc.Certificates[i])
					return err == nil && suite.Contains(algo)
				})
				if !covered {
					return nil, serrors.JoinNoStack(ErrInvalidGroup, nil,
						"reason", "voting group lacks a certificate for suite (GRP-3/SUITE-5)",
						"anchor", anchor, "suite", si)
				}
			}
		}
	}
	if n := groups.count(cl.Sensitive); n < trc.Quorum {
		return nil, serrors.JoinNoStack(ErrNotEnoughVoters, nil,
			"sensitive_voting_groups", n, "quorum", trc.Quorum)
	}
	if n := groups.count(cl.Regular); n < trc.Quorum {
		return nil, serrors.JoinNoStack(ErrNotEnoughVoters, nil,
			"regular_voting_groups", n, "quorum", trc.Quorum)
	}
	return groups, nil
}

// validateSuiteRoots checks the second half of SUITE-7: the TRC contains at
// least one root certificate per suite.
func (trc *TRC) validateSuiteRoots(cl classified) error {
	if trc.SignatureSuites == nil {
		return nil
	}
	for si, suite := range trc.Suites() {
		found := false
		for _, root := range cl.Root {
			algo, err := sigalg.ForCertificateKey(root)
			if err == nil && suite.Contains(algo) {
				found = true
				break
			}
		}
		if !found {
			return serrors.JoinNoStack(ErrMissingSuiteRoot, nil, "suite", si)
		}
	}
	return nil
}

// equalPolicy reports whether both TRCs carry the same signatureAlgorithms
// and signatureSuites fields (presence and content).
func equalPolicy(a, b *TRC) bool {
	ea, errA := encodePolicyFields(a)
	eb, errB := encodePolicyFields(b)
	return errA == nil && errB == nil && slices.Equal(ea, eb)
}

func encodePolicyFields(trc *TRC) ([]byte, error) {
	var out []byte
	if trc.SignatureAlgorithms != nil {
		raw, err := asn1.Marshal(toASN1Policy(*trc.SignatureAlgorithms))
		if err != nil {
			return nil, err
		}
		out = append(out, 0xa2)
		out = append(out, raw...)
	}
	if trc.SignatureSuites != nil {
		raw, err := asn1.Marshal(toASN1Suites(trc.SignatureSuites))
		if err != nil {
			return nil, err
		}
		out = append(out, 0xa3)
		out = append(out, raw...)
	}
	return out, nil
}

// SuitesForChain returns the indices of the suites the given certificate path
// is inside of (SUITE-7): the key of the leaf, every signature on the path and
// the key of the root are in the suite. The path must start with the leaf and
// end with the root.
func SuitesForChain(suites []SignatureSuite, path []*x509.Certificate) []int {
	if len(path) == 0 {
		return nil
	}
	var algos []asn1.ObjectIdentifier
	leaf, err := sigalg.ForCertificateKey(path[0])
	if err != nil {
		return nil
	}
	algos = append(algos, leaf)
	for i, c := range path {
		if i == len(path)-1 {
			// The root's self-signature does not matter; its key does.
			rootKey, err := sigalg.ForCertificateKey(c)
			if err != nil {
				return nil
			}
			algos = append(algos, rootKey)
			break
		}
		a, err := sigalg.ForCertificateSignature(c)
		if err != nil {
			return nil
		}
		algos = append(algos, a)
	}
	var r []int
	for si, suite := range suites {
		if !slices.ContainsFunc(algos, func(a asn1.ObjectIdentifier) bool {
			return !suite.Contains(a)
		}) {
			r = append(r, si)
		}
	}
	return r
}

// CheckIssuance checks SUITE-6: a CA must not issue a certificate whose key
// algorithm shares no suite with the CA's own key algorithm.
func CheckIssuance(suites []SignatureSuite, caKey, subjectKey asn1.ObjectIdentifier) error {
	for _, s := range suites {
		if s.Contains(caKey) && s.Contains(subjectKey) {
			return nil
		}
	}
	return serrors.New("issuer and subject key share no signature suite (SUITE-6)",
		"issuer_key", sigalg.Name(caKey), "subject_key", sigalg.Name(subjectKey))
}
