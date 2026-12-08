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

package segment

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/pkg/scrypto/signed"
)

// Labels of the signature inputs of AS entries.
const (
	// AdditionalSignatureLabel is the label of additional signatures on AS
	// entries.
	AdditionalSignatureLabel = "SCION-PCB-additional-signature-v1"
	// PrimarySignatureV2Label is the label of the v2 primary signature input,
	// which covers the entry's own additional signatures.
	PrimarySignatureV2Label = "SCION-PCB-primary-signature-v2"
)

// SignatureManifest is the signed extension that lists exactly the
// algorithms the AS signed the entry with, primary included.
type SignatureManifest struct {
	Algorithms []asn1.ObjectIdentifier
}

// Contains reports whether the manifest lists the algorithm.
func (m *SignatureManifest) Contains(oid asn1.ObjectIdentifier) bool {
	return m != nil && sigalg.Contains(m.Algorithms, oid)
}

func signatureManifestFromPB(pb *cppb.SignatureManifest) (*SignatureManifest, error) {
	if pb == nil {
		return nil, nil
	}
	m := &SignatureManifest{Algorithms: make([]asn1.ObjectIdentifier, 0, len(pb.Algorithms))}
	for i, raw := range pb.Algorithms {
		oid, err := sigalg.Unmarshal(raw)
		if err != nil {
			return nil, serrors.Wrap("parsing signature manifest", err, "index", i)
		}
		m.Algorithms = append(m.Algorithms, oid)
	}
	return m, nil
}

func signatureManifestToPB(m *SignatureManifest) *cppb.SignatureManifest {
	if m == nil {
		return nil
	}
	pb := &cppb.SignatureManifest{Algorithms: make([][]byte, 0, len(m.Algorithms))}
	for _, oid := range m.Algorithms {
		raw, err := sigalg.Marshal(oid)
		if err != nil {
			panic(fmt.Sprintf("encoding OID %s: %v", oid, err))
		}
		pb.Algorithms = append(pb.Algorithms, raw)
	}
	return pb
}

// EntrySigner provides one signature on an AS entry.
type EntrySigner interface {
	// SignatureAlgorithm returns the algorithm of the signer's key.
	SignatureAlgorithm() asn1.ObjectIdentifier
	// EntryHeader returns the header for the signature: the primary
	// signature or an additional one. For the primary signature, v2
	// selects SIGNATURE_ALGORITHM_OID; additional signatures always use
	// it. The associated data length is set by the caller.
	EntryHeader(ctx context.Context, primary, v2 bool) (signed.Header, error)
	// Key returns the private key.
	Key() crypto.Signer
}

// EntrySigners are the signers for one AS entry.
type EntrySigners struct {
	// Primary creates the primary signature.
	Primary EntrySigner
	// Additional create the additional signatures, in this order.
	Additional []EntrySigner
	// V2 selects SIGNATURE_ALGORITHM_OID and the v2 input for the primary
	// signature. It must be set once the key ID is no longer pinned to the
	// last TRC that draft-15 relying parties can verify.
	V2 bool
	// Manifest forces the signature manifest even if there are no
	// additional signatures. With additional signatures, the manifest is
	// always set.
	Manifest bool
}

// Algorithms returns the algorithms of all signers, primary first.
func (s EntrySigners) Algorithms() []asn1.ObjectIdentifier {
	r := []asn1.ObjectIdentifier{s.Primary.SignatureAlgorithm()}
	for _, a := range s.Additional {
		r = append(r, a.SignatureAlgorithm())
	}
	return r
}

// AddASEntryMulti adds the AS entry and signs it with the primary and the
// additional signers.
//
// The manifest is set to exactly the algorithms signed with. The additional
// signatures cover the body of this entry, the segment info, and every
// earlier entry with all its signatures; they never cover the primary header
// or signature of their own entry. They are created first. The primary
// header, including its associated_data_length, is built afterwards, and the
// primary signature is created last. With V2, the primary signature covers
// the additional signatures of this entry as well.
func (ps *PathSegment) AddASEntryMulti(ctx context.Context, asEntry ASEntry,
	signers EntrySigners) error {

	if signers.Primary == nil {
		return serrors.New("primary signer must be set")
	}
	algos := signers.Algorithms()
	for i, a := range algos {
		if slices.ContainsFunc(algos[i+1:], a.Equal) {
			return serrors.New("two signatures with the same algorithm", "algorithm",
				sigalg.Name(a))
		}
	}
	if len(signers.Additional) > 0 || signers.Manifest {
		asEntry.Extensions.SignatureManifest = &SignatureManifest{Algorithms: algos}
	} else {
		asEntry.Extensions.SignatureManifest = nil
	}
	body, err := encodeASEntryBody(asEntry)
	if err != nil {
		return err
	}
	idx := len(ps.ASEntries)
	prev := ps.previousEntryParts(idx)

	// 1. Additional signatures over the body. The body bytes are exactly the
	// bytes placed in the primary HeaderAndBody's body field below.
	addParts := additionalParts(body, ps.Info.Raw, prev)
	adds := make([]*cryptopb.AdditionalSignature, 0, len(signers.Additional))
	for _, a := range signers.Additional {
		hdr, err := a.EntryHeader(ctx, false, true)
		if err != nil {
			return serrors.Wrap("creating additional header", err)
		}
		sig, err := signed.SignAdditional(hdr, a.Key(), AdditionalSignatureLabel, addParts...)
		if err != nil {
			return serrors.Wrap("creating additional signature", err,
				"algorithm", sigalg.Name(a.SignatureAlgorithm()))
		}
		adds = append(adds, sig)
	}

	// 2. Primary header and signature, built only now, so the
	// associated_data_length is computed from the final associated data.
	primHdr, err := signers.Primary.EntryHeader(ctx, true, signers.V2)
	if err != nil {
		return serrors.Wrap("creating primary header", err)
	}
	var msg *cryptopb.SignedMessage
	if signers.V2 {
		msg, err = signed.SignLabeled(primHdr, body, signers.Primary.Key(),
			PrimarySignatureV2Label, v2Parts(adds, ps.Info.Raw, prev)...)
	} else {
		ad := ps.associatedData(idx)
		primHdr.AssociatedDataLength = 0
		for _, d := range ad {
			primHdr.AssociatedDataLength += len(d)
		}
		msg, err = signed.Sign(primHdr, body, signers.Primary.Key(), ad...)
	}
	if err != nil {
		return serrors.Wrap("creating primary signature", err)
	}
	msg.AdditionalSignatures = adds
	asEntry.Signed = msg
	ps.ASEntries = append(ps.ASEntries, asEntry)
	return nil
}

// previousEntryParts returns, for every entry before idx, its primary
// header_and_body and signature followed by the header_and_body and
// signature of each of its additional signatures, in order.
func (ps *PathSegment) previousEntryParts(idx int) [][]byte {
	var parts [][]byte
	for j := range idx {
		s := ps.ASEntries[j].Signed
		parts = append(parts, s.GetHeaderAndBody(), s.GetSignature())
		for _, a := range s.GetAdditionalSignatures() {
			parts = append(parts, a.GetHeaderAndBody(), a.GetSignature())
		}
	}
	return parts
}

func v2Parts(adds []*cryptopb.AdditionalSignature, segInfo []byte, prev [][]byte) [][]byte {
	parts := make([][]byte, 0, 2*len(adds)+1+len(prev))
	for _, a := range adds {
		parts = append(parts, a.GetHeaderAndBody(), a.GetSignature())
	}
	parts = append(parts, segInfo)
	return append(parts, prev...)
}

// primaryAssociatedData returns the associated data of the primary signature
// of the entry at idx. The entry's own header decides which input is used:
// the legacy input for the ECDSA enum values, the v2 input for
// SIGNATURE_ALGORITHM_OID.
func (ps *PathSegment) primaryAssociatedData(idx int) ([][]byte, error) {
	hdr, err := signed.ExtractUnverifiedHeader(ps.ASEntries[idx].Signed)
	if err != nil {
		return nil, err
	}
	if hdr.SignatureAlgorithm != signed.SignatureAlgorithmOID {
		return ps.associatedData(idx), nil
	}
	ad := signed.LabeledAssociatedData(PrimarySignatureV2Label,
		v2Parts(ps.ASEntries[idx].Signed.GetAdditionalSignatures(), ps.Info.Raw,
			ps.previousEntryParts(idx))...)
	return [][]byte{ad}, nil
}

// additionalSignatureParts returns the parts of the additional signature
// input of the entry at idx. The body is taken from the decoded primary
// HeaderAndBody as transmitted, never re-encoded.
func (ps *PathSegment) additionalSignatureParts(idx int) ([][]byte, error) {
	body, err := signed.ExtractUnverifiedBody(ps.ASEntries[idx].Signed)
	if err != nil {
		return nil, serrors.Wrap("extracting entry body", err)
	}
	return additionalParts(body, ps.Info.Raw, ps.previousEntryParts(idx)), nil
}

// additionalParts returns the parts after the label of the additional
// signature input: lp(body(i)) || lp(seg_info) || earlier entries.
func additionalParts(body, segInfo []byte, prev [][]byte) [][]byte {
	return append([][]byte{body, segInfo}, prev...)
}

// SignatureStatus is the result of verifying one signature.
type SignatureStatus int

const (
	// SignatureInvalid means the signature was verified and failed, or it
	// is malformed.
	SignatureInvalid SignatureStatus = iota
	// SignatureValid means the signature was verified successfully.
	SignatureValid
	// SignatureUnsupported means the verifier does not support the
	// algorithm, and did not verify the signature.
	SignatureUnsupported
	// SignatureTRCUnavailable means the TRC the key ID references could not
	// be fetched or verified.
	SignatureTRCUnavailable
)

func (s SignatureStatus) String() string {
	switch s {
	case SignatureInvalid:
		return "invalid"
	case SignatureValid:
		return "valid"
	case SignatureUnsupported:
		return "unsupported"
	case SignatureTRCUnavailable:
		return "trc_unavailable"
	}
	return fmt.Sprintf("UNKNOWN(%d)", int(s))
}

// SignatureResult is the result of verifying one signature of an entry.
type SignatureResult struct {
	Algorithm asn1.ObjectIdentifier
	Status    SignatureStatus
	// ChainPath is the certificate path from the signing certificate to the
	// root: [AS, CA, root]. Set if the status is SignatureValid.
	ChainPath []*x509.Certificate
	Err       error
}

// EntryPolicy is the signature policy of one active TRC.
type EntryPolicy struct {
	TRC        cppki.TRCID
	Algorithms cppki.SignatureAlgorithmPolicy
	Suites     []cppki.SignatureSuite
}

// PolicyFromTRC returns the effective policy of the TRC.
func PolicyFromTRC(trc *cppki.TRC) EntryPolicy {
	return EntryPolicy{
		TRC:        trc.ID,
		Algorithms: trc.AlgorithmPolicy(),
		Suites:     trc.Suites(),
	}
}

// EntryVerifier verifies AS entries with additional signatures against the
// signature policy of the TRCs.
type EntryVerifier interface {
	// VerifyPrimary verifies the primary signature with the associated
	// data.
	VerifyPrimary(ctx context.Context, msg *cryptopb.SignedMessage,
		associatedData ...[]byte) SignatureResult
	// VerifyAdditional verifies an additional signature. The result status
	// is SignatureTRCUnavailable if the TRC referenced by the key ID cannot
	// be obtained.
	VerifyAdditional(ctx context.Context, sig *cryptopb.AdditionalSignature,
		label string, parts ...[]byte) SignatureResult
	// EntryPolicies returns the policies of the active TRCs of the ISD: the
	// latest TRC, plus its predecessor during the grace period.
	EntryPolicies(ctx context.Context, isd addr.ISD) ([]EntryPolicy, error)
	// SupportsAlgorithm reports whether the verifier can verify signatures
	// with the algorithm.
	SupportsAlgorithm(asn1.ObjectIdentifier) bool
}

// ErrEntryPolicy indicates that an AS entry does not satisfy the signature
// policy.
var ErrEntryPolicy = errors.New("AS entry does not satisfy signature policy")

// VerifyASEntryMulti verifies the AS entry at idx with all its signatures:
//
//  1. The primary signature is verified (legacy or v2 input, chosen by its
//     header).
//  2. Additional signatures are verified if the verifier supports the
//     algorithm.
//  3. The algorithms present must match the signature manifest exactly. An
//     entry without manifest is a legacy entry and must not carry additional
//     signatures.
//  4. The entry must satisfy the policy of at least one active TRC of the
//     entry's ISD (see CheckEntryPolicy).
func (ps *PathSegment) VerifyASEntryMulti(ctx context.Context, v EntryVerifier, idx int) error {
	if err := ps.validateIdx(idx); err != nil {
		return err
	}
	entry := ps.ASEntries[idx]
	ad, err := ps.primaryAssociatedData(idx)
	if err != nil {
		return err
	}
	primary := v.VerifyPrimary(ctx, entry.Signed, ad...)
	if primary.Status != SignatureValid {
		return serrors.Wrap("verifying primary signature", primary.Err,
			"status", primary.Status)
	}
	parts, err := ps.additionalSignatureParts(idx)
	if err != nil {
		return err
	}
	var adds []SignatureResult
	for i, a := range entry.Signed.GetAdditionalSignatures() {
		hdr, err := signed.ExtractAdditionalHeader(a)
		if err != nil {
			return serrors.Wrap("parsing additional signature", err, "index", i)
		}
		if !v.SupportsAlgorithm(hdr.SignatureAlgorithmOID) {
			adds = append(adds, SignatureResult{
				Algorithm: hdr.SignatureAlgorithmOID,
				Status:    SignatureUnsupported,
			})
			continue
		}
		r := v.VerifyAdditional(ctx, a, AdditionalSignatureLabel, parts...)
		r.Algorithm = hdr.SignatureAlgorithmOID
		adds = append(adds, r)
	}
	if err := checkManifest(entry.Extensions.SignatureManifest, primary, adds); err != nil {
		return err
	}
	policies, err := v.EntryPolicies(ctx, entry.Local.ISD())
	if err != nil {
		return serrors.Wrap("loading signature policy", err, "isd", entry.Local.ISD())
	}
	if len(policies) == 0 {
		return serrors.New("no active TRC for signature policy", "isd", entry.Local.ISD())
	}
	var errs []error
	for _, p := range policies {
		err := CheckEntryPolicy(p, primary, adds)
		if err == nil {
			return nil
		}
		errs = append(errs, serrors.Wrap("policy not satisfied", err, "trc", p.TRC))
	}
	return serrors.JoinNoStack(ErrEntryPolicy, errors.Join(errs...))
}

func checkManifest(m *SignatureManifest, primary SignatureResult, adds []SignatureResult) error {
	present := []asn1.ObjectIdentifier{primary.Algorithm}
	for _, a := range adds {
		present = append(present, a.Algorithm)
	}
	for i, a := range present {
		if slices.ContainsFunc(present[i+1:], a.Equal) {
			return serrors.New("two signatures with the same algorithm",
				"algorithm", sigalg.Name(a))
		}
	}
	if m == nil {
		if len(adds) > 0 {
			return serrors.New("additional signatures on entry without signature manifest")
		}
		return nil
	}
	for i, a := range m.Algorithms {
		if slices.ContainsFunc(m.Algorithms[i+1:], a.Equal) {
			return serrors.New("duplicate algorithm in signature manifest",
				"algorithm", sigalg.Name(a))
		}
	}
	for _, a := range m.Algorithms {
		if !sigalg.Contains(present, a) {
			return serrors.New("signature listed in manifest is missing",
				"algorithm", sigalg.Name(a))
		}
	}
	for _, a := range present {
		if !m.Contains(a) {
			return serrors.New("signature with algorithm not in manifest",
				"algorithm", sigalg.Name(a))
		}
	}
	return nil
}

// CheckEntryPolicy checks the verification results of an entry against one
// policy:
//
//   - An additional signature whose algorithm the policy does not list is
//     ignored.
//   - A required algorithm must verify. An optional one must verify if
//     supported; it is skipped if not supported or if its TRC is
//     unavailable.
//   - Every suite must be satisfied by a signature with an algorithm of the
//     suite that verified with a chain inside the suite (SUITE-7), or that
//     was skipped because the algorithm is not supported.
//
// The primary signature must have been verified successfully.
func CheckEntryPolicy(p EntryPolicy, primary SignatureResult, adds []SignatureResult) error {
	type counted struct {
		algo    asn1.ObjectIdentifier
		skipped bool
		suites  []int
	}
	var cs []counted
	add := func(r SignatureResult) {
		c := counted{algo: r.Algorithm, skipped: r.Status == SignatureUnsupported}
		if r.Status == SignatureValid {
			c.suites = cppki.SuitesForChain(p.Suites, r.ChainPath)
		}
		cs = append(cs, c)
	}
	if p.Algorithms.Allows(primary.Algorithm) {
		add(primary)
	}
	for _, r := range adds {
		switch {
		case p.Algorithms.IsRequired(r.Algorithm):
			if r.Status != SignatureValid {
				return serrors.New("required signature not valid",
					"algorithm", sigalg.Name(r.Algorithm), "status", r.Status, "err", r.Err)
			}
		case p.Algorithms.IsOptional(r.Algorithm):
			switch r.Status {
			case SignatureValid, SignatureUnsupported:
			case SignatureTRCUnavailable:
				// Skipped, but does not count toward any suite.
				continue
			default:
				return serrors.New("optional signature not valid",
					"algorithm", sigalg.Name(r.Algorithm), "status", r.Status, "err", r.Err)
			}
		default:
			// Not listed: ignored.
			continue
		}
		add(r)
	}
	var missing []string
	for si, suite := range p.Suites {
		ok := slices.ContainsFunc(cs, func(c counted) bool {
			if !suite.Contains(c.algo) {
				return false
			}
			return c.skipped || slices.Contains(c.suites, si)
		})
		if !ok {
			names := make([]string, 0, len(suite))
			for _, a := range suite {
				names = append(names, sigalg.Name(a))
			}
			missing = append(missing, "{"+strings.Join(names, ",")+"}")
		}
	}
	if len(missing) > 0 {
		return serrors.New("signature suites not satisfied", "suites", missing)
	}
	return nil
}
