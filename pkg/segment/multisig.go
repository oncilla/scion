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

	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto"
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
		if err := checkSignerKeyID(hdr, asEntry.Local); err != nil {
			return serrors.Wrap("additional signer", err,
				"algorithm", sigalg.Name(a.SignatureAlgorithm()))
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
	if err := checkSignerKeyID(primHdr, asEntry.Local); err != nil {
		return serrors.Wrap("primary signer", err)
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

// checkSignerKeyID checks that the key ID of the header names the ISD-AS of
// the entry: every signature on an entry is made with a certificate of the
// entry's own AS.
func checkSignerKeyID(hdr signed.Header, local addr.IA) error {
	var keyID cppb.VerificationKeyID
	if err := proto.Unmarshal(hdr.VerificationKeyID, &keyID); err != nil {
		return serrors.Wrap("parsing verification key ID", err)
	}
	if ia := addr.IA(keyID.IsdAs); !ia.Equal(local) {
		return serrors.New("key ID names a different ISD-AS", "expected", local, "actual", ia)
	}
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
	// data. On success, the result carries the certificate path.
	VerifyPrimary(ctx context.Context, msg *cryptopb.SignedMessage,
		associatedData ...[]byte) SignatureResult
	// VerifyAdditional verifies an additional signature. The TRC its key ID
	// references is fetched if needed; if it cannot be fetched or verified,
	// the status is SignatureTRCUnavailable. A key ID that references a TRC
	// that does not list the signature's algorithm makes it invalid.
	VerifyAdditional(ctx context.Context, sig *cryptopb.AdditionalSignature,
		label string, parts ...[]byte) SignatureResult
	// EntryPolicies returns the policies of the active TRCs of the ISD: the
	// latest TRC, plus its predecessor during the grace period. It only uses
	// locally stored TRCs and never fetches.
	EntryPolicies(ctx context.Context, isd addr.ISD) ([]EntryPolicy, error)
	// StoredTRCPolicy returns the policy of the TRC if it is stored locally.
	// It never fetches.
	StoredTRCPolicy(ctx context.Context, id cppki.TRCID) (EntryPolicy, bool, error)
	// FetchTRC makes the TRC and its predecessors up to the latest locally
	// stored one available, fetching and verifying them if needed.
	FetchTRC(ctx context.Context, id cppki.TRCID) error
	// SupportsAlgorithm reports whether the verifier implements the
	// algorithm. This is fixed when the software is built.
	SupportsAlgorithm(asn1.ObjectIdentifier) bool
}

// ErrEntryPolicy indicates that an AS entry does not satisfy the signature
// policy.
var ErrEntryPolicy = errors.New("AS entry does not satisfy signature policy")

// entrySignature is one signature of an AS entry, as parsed in step 1.
type entrySignature struct {
	// algorithm is the algorithm the header declares; a legacy enum value
	// is mapped to its OID.
	algorithm asn1.ObjectIdentifier
	// ia and trc are taken from the verification key ID.
	ia  addr.IA
	trc cppki.TRCID
	// additional is nil for the primary signature.
	additional *cryptopb.AdditionalSignature
}

// VerifyASEntryMulti verifies the AS entry at idx with all its signatures.
//
// Steps 1 to 3 use only data in the entry and locally stored TRCs:
//
//  1. Structure: no field of a HeaderAndBody appears twice; additional
//     signatures have an empty body, SIGNATURE_ALGORITHM_OID and empty
//     metadata; no algorithm appears twice, primary included; the manifest
//     lists each algorithm once and matches the signatures exactly. Without
//     a manifest, the entry carries no additional signatures.
//  2. Key binding: every key ID names the entry's ISD-AS, and the TRC of an
//     additional signature's key ID lists its algorithm (checked here if the
//     TRC is stored, otherwise once it is fetched in step 5).
//  3. Policy: every algorithm is listed in the active TRC under evaluation.
//     If no active TRC lists them all, and a key ID references a newer TRC,
//     that TRC is fetched once and the policies are evaluated again.
//
// Steps 4 to 7 verify the signatures (once, results are shared) and check
// them against each active TRC that passed step 3:
//
//  4. The primary verifies. With a manifest, its key maps to the algorithm
//     its header declares.
//  5. Additional signatures are verified if the verifier implements the
//     algorithm, and skipped otherwise without any lookup.
//  6. and 7. see CheckEntryPolicy.
//
// The entry is valid if steps 3 to 7 pass for at least one active TRC.
func (ps *PathSegment) VerifyASEntryMulti(ctx context.Context, v EntryVerifier, idx int) error {
	if err := ps.validateIdx(idx); err != nil {
		return err
	}
	entry := ps.ASEntries[idx]

	// Step 1: structure.
	sigs, err := entryStructure(entry)
	if err != nil {
		return serrors.Wrap("invalid entry structure", err)
	}
	// Step 2: key binding.
	if err := checkKeyBinding(ctx, v, entry.Local, sigs); err != nil {
		return serrors.Wrap("invalid key binding", err)
	}
	// Step 3: policy, with at most one fallback fetch.
	policies, err := listingPolicies(ctx, v, entry.Local, sigs)
	if err != nil {
		return serrors.JoinNoStack(ErrEntryPolicy, err)
	}

	// Step 4: primary signature.
	ad, err := ps.primaryAssociatedData(idx)
	if err != nil {
		return err
	}
	primary := v.VerifyPrimary(ctx, entry.Signed, ad...)
	if primary.Status != SignatureValid {
		return serrors.Wrap("verifying primary signature", primary.Err,
			"status", primary.Status)
	}
	if len(primary.ChainPath) == 0 {
		return serrors.New("verifying primary signature: no certificate path")
	}
	keyAlgo, err := sigalg.ForPublicKey(primary.ChainPath[0].PublicKey)
	if err != nil {
		return serrors.Wrap("primary key algorithm", err)
	}
	if entry.Extensions.SignatureManifest != nil && !keyAlgo.Equal(sigs[0].algorithm) {
		return serrors.New("primary key does not match declared algorithm",
			"declared", sigalg.Name(sigs[0].algorithm), "key", sigalg.Name(keyAlgo))
	}
	// For steps 1, 3 and 7 the primary's algorithm is the one its key maps
	// to; for entries with a manifest it is the declared one.
	primary.Algorithm = keyAlgo

	// Step 5: additional signatures, verified once for all policies.
	var parts [][]byte
	adds := make([]SignatureResult, 0, len(sigs)-1)
	for _, s := range sigs[1:] {
		if !v.SupportsAlgorithm(s.algorithm) {
			// No certificate chain lookup, no TRC fetch.
			adds = append(adds, SignatureResult{
				Algorithm: s.algorithm,
				Status:    SignatureUnsupported,
			})
			continue
		}
		if parts == nil {
			if parts, err = ps.additionalSignatureParts(idx); err != nil {
				return err
			}
		}
		r := v.VerifyAdditional(ctx, s.additional, AdditionalSignatureLabel, parts...)
		r.Algorithm = s.algorithm
		adds = append(adds, r)
	}

	// Steps 5 to 7 per active TRC.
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

// entryStructure performs step 1 of the verification and returns the
// signatures of the entry, primary first.
func entryStructure(entry ASEntry) ([]entrySignature, error) {
	msg := entry.Signed
	if msg == nil {
		return nil, serrors.New("entry not signed")
	}
	if err := signed.CheckUniqueFields(msg.HeaderAndBody); err != nil {
		return nil, serrors.Wrap("primary signature", err)
	}
	hdr, err := signed.ExtractUnverifiedHeader(msg)
	if err != nil {
		return nil, serrors.Wrap("primary signature", err)
	}
	primary, err := parseEntrySignature((*signed.Header)(hdr), nil)
	if err != nil {
		return nil, serrors.Wrap("primary signature", err)
	}
	sigs := []entrySignature{primary}
	for i, a := range msg.GetAdditionalSignatures() {
		if a == nil {
			return nil, serrors.New("nil additional signature", "index", i)
		}
		if err := signed.CheckUniqueFields(a.HeaderAndBody); err != nil {
			return nil, serrors.Wrap("additional signature", err, "index", i)
		}
		hdr, err := signed.ExtractAdditionalHeader(a)
		if err != nil {
			return nil, serrors.Wrap("additional signature", err, "index", i)
		}
		s, err := parseEntrySignature(hdr, a)
		if err != nil {
			return nil, serrors.Wrap("additional signature", err, "index", i)
		}
		sigs = append(sigs, s)
	}
	algos := make([]asn1.ObjectIdentifier, 0, len(sigs))
	for _, s := range sigs {
		algos = append(algos, s.algorithm)
	}
	if err := checkManifest(entry.Extensions.SignatureManifest, algos); err != nil {
		return nil, err
	}
	return sigs, nil
}

func parseEntrySignature(hdr *signed.Header,
	add *cryptopb.AdditionalSignature) (entrySignature, error) {

	// Unknown and unspecified enum values are rejected here, never treated
	// as ECDSA.
	algo, err := hdr.AlgorithmOID()
	if err != nil {
		return entrySignature{}, err
	}
	var keyID cppb.VerificationKeyID
	if err := proto.Unmarshal(hdr.VerificationKeyID, &keyID); err != nil {
		return entrySignature{}, serrors.Wrap("parsing verification key ID", err)
	}
	ia := addr.IA(keyID.IsdAs)
	return entrySignature{
		algorithm: algo,
		ia:        ia,
		trc: cppki.TRCID{
			ISD:    ia.ISD(),
			Base:   scrypto.Version(keyID.TrcBase),   // nolint - name from published protobuf
			Serial: scrypto.Version(keyID.TrcSerial), // nolint - name from published protobuf
		},
		additional: add,
	}, nil
}

// checkManifest checks that no algorithm appears on two signatures, and that
// the manifest lists each algorithm once and exactly matches the algorithms
// present. Without a manifest, the entry counts as having the manifest
// {primary} and must not carry additional signatures. present lists the
// primary's algorithm first.
func checkManifest(m *SignatureManifest, present []asn1.ObjectIdentifier) error {
	for i, a := range present {
		if slices.ContainsFunc(present[i+1:], a.Equal) {
			return serrors.New("two signatures with the same algorithm",
				"algorithm", sigalg.Name(a))
		}
	}
	if m == nil {
		if len(present) > 1 {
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

// checkKeyBinding performs step 2: every key ID names the entry's local
// ISD-AS, and the key ID of every additional signature references a TRC that
// lists its algorithm. The TRC check uses locally stored TRCs only; a TRC
// that is not stored is checked by VerifyAdditional once it is fetched.
func checkKeyBinding(ctx context.Context, v EntryVerifier, local addr.IA,
	sigs []entrySignature) error {

	for i, s := range sigs {
		if !s.ia.Equal(local) {
			return serrors.New("key ID names a different ISD-AS",
				"index", i, "expected", local, "actual", s.ia)
		}
	}
	return checkKeyIDTRCs(ctx, v, sigs)
}

func checkKeyIDTRCs(ctx context.Context, v EntryVerifier, sigs []entrySignature) error {
	for i, s := range sigs[1:] {
		p, ok, err := v.StoredTRCPolicy(ctx, s.trc)
		if err != nil {
			return serrors.Wrap("loading TRC of key ID", err, "trc", s.trc)
		}
		if ok && !p.Algorithms.Allows(s.algorithm) {
			return serrors.New("key ID references a TRC that does not list the algorithm",
				"additional_index", i, "trc", s.trc, "algorithm", sigalg.Name(s.algorithm))
		}
	}
	return nil
}

// listingPolicies performs step 3. It returns the policies of the active
// TRCs that list every algorithm of the entry. If there are none, and a key
// ID references a TRC newer than the latest stored one, that TRC is fetched
// once and the policies are evaluated again.
func listingPolicies(ctx context.Context, v EntryVerifier, local addr.IA,
	sigs []entrySignature) ([]EntryPolicy, error) {

	policies, err := activePolicies(ctx, v, local.ISD())
	if err != nil {
		return nil, err
	}
	listing, unlisted := filterListing(policies, sigs)
	if len(listing) > 0 {
		return listing, nil
	}
	var latest scrypto.Version
	for _, p := range policies {
		latest = max(latest, p.TRC.Serial)
	}
	var newer cppki.TRCID
	for _, s := range sigs {
		if s.trc.Serial > latest && s.trc.Serial > newer.Serial {
			newer = s.trc
		}
	}
	if newer.Serial == 0 {
		return nil, unlisted
	}
	if err := v.FetchTRC(ctx, newer); err != nil {
		return nil, errors.Join(unlisted,
			serrors.Wrap("fetching TRC referenced by key ID", err, "trc", newer))
	}
	if err := checkKeyIDTRCs(ctx, v, sigs); err != nil {
		return nil, serrors.Wrap("invalid key binding", err)
	}
	if policies, err = activePolicies(ctx, v, local.ISD()); err != nil {
		return nil, err
	}
	listing, unlisted = filterListing(policies, sigs)
	if len(listing) > 0 {
		return listing, nil
	}
	return nil, unlisted
}

func activePolicies(ctx context.Context, v EntryVerifier, isd addr.ISD) ([]EntryPolicy, error) {
	policies, err := v.EntryPolicies(ctx, isd)
	if err != nil {
		return nil, serrors.Wrap("loading signature policy", err, "isd", isd)
	}
	if len(policies) == 0 {
		return nil, serrors.New("no active TRC for signature policy", "isd", isd)
	}
	return policies, nil
}

// filterListing returns the policies that list every algorithm of the entry,
// and an error that describes why the others do not.
func filterListing(policies []EntryPolicy, sigs []entrySignature) ([]EntryPolicy, error) {
	var listing []EntryPolicy
	var errs []error
	for _, p := range policies {
		if err := checkListed(p, sigs); err != nil {
			errs = append(errs, serrors.Wrap("policy not satisfied", err, "trc", p.TRC))
			continue
		}
		listing = append(listing, p)
	}
	return listing, errors.Join(errs...)
}

// checkListed checks that every algorithm of the entry, using the primary's
// declared algorithm, is required or optional in the policy.
func checkListed(p EntryPolicy, sigs []entrySignature) error {
	for _, s := range sigs {
		if !p.Algorithms.Allows(s.algorithm) {
			return serrors.New("algorithm not listed in signature policy",
				"algorithm", sigalg.Name(s.algorithm))
		}
	}
	return nil
}

// CheckEntryPolicy checks the verification results of an entry against one
// policy (steps 5 to 7 of the verification). Step 3 must have passed for the
// policy, and the primary signature must have been verified successfully;
// its Algorithm is the one its key maps to.
//
//   - A required algorithm must verify: a signature that is invalid,
//     unverifiable because its TRC is unavailable, or not implemented by the
//     verifier rejects the entry.
//   - An optional algorithm must verify if implemented. If not implemented,
//     it is skipped. If its TRC is unavailable, it is not counted.
//   - Every suite must be satisfied by a signature with an algorithm of the
//     suite that verified with a chain inside the suite (SUITE-7), or that
//     was skipped because the verifier does not implement its algorithm. One
//     signature may satisfy several suites (SUITE-2).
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
	add(primary)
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
				// Unverifiable: does not count toward any suite.
				continue
			default:
				return serrors.New("optional signature not valid",
					"algorithm", sigalg.Name(r.Algorithm), "status", r.Status, "err", r.Err)
			}
		default:
			return serrors.New("algorithm not listed in signature policy",
				"algorithm", sigalg.Name(r.Algorithm))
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
