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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	"github.com/scionproto/scion/pkg/slayers/path"
)

const (
	pbES384       = cryptopb.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384
	pbUnspecified = cryptopb.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
)

var (
	trcN  = cppki.TRCID{ISD: 1, Base: 1, Serial: 1}
	trcN1 = cppki.TRCID{ISD: 1, Base: 1, Serial: 2}
	trcN2 = cppki.TRCID{ISD: 1, Base: 1, Serial: 3}
)

// testSigner is an EntrySigner with a configurable key ID. declared, if
// set, is the algorithm the signer claims; the legacy enum is derived from
// it for legacy primaries.
type testSigner struct {
	key      crypto.Signer
	ia       addr.IA
	trc      cppki.TRCID
	declared asn1.ObjectIdentifier
}

func (s testSigner) SignatureAlgorithm() asn1.ObjectIdentifier {
	if s.declared != nil {
		return s.declared
	}
	oid, err := sigalg.ForPublicKey(s.key.Public())
	if err != nil {
		panic(err)
	}
	return oid
}

func (s testSigner) EntryHeader(_ context.Context, primary, v2 bool) (signed.Header, error) {
	keyID, err := proto.Marshal(&cppb.VerificationKeyID{
		IsdAs:        uint64(s.ia),
		SubjectKeyId: skid(s.key.Public()),
		TrcBase:      uint64(s.trc.Base),
		TrcSerial:    uint64(s.trc.Serial),
	})
	if err != nil {
		return signed.Header{}, err
	}
	hdr := signed.Header{VerificationKeyID: keyID, Timestamp: time.Now()}
	algo := s.SignatureAlgorithm()
	if primary && !v2 {
		switch {
		case algo.Equal(sigalg.ECDSAWithSHA256):
			hdr.SignatureAlgorithm = signed.ECDSAWithSHA256
		case algo.Equal(sigalg.ECDSAWithSHA384):
			hdr.SignatureAlgorithm = signed.ECDSAWithSHA384
		case algo.Equal(sigalg.ECDSAWithSHA512):
			hdr.SignatureAlgorithm = signed.ECDSAWithSHA512
		default:
			return signed.Header{}, serrors.New("no legacy enum", "algorithm", algo)
		}
		return hdr, nil
	}
	hdr.SignatureAlgorithm = signed.SignatureAlgorithmOID
	hdr.SignatureAlgorithmOID = algo
	return hdr, nil
}

func (s testSigner) Key() crypto.Signer { return s.key }

func skid(pub crypto.PublicKey) []byte {
	id, err := cppki.SubjectKeyID(pub)
	if err != nil {
		panic(err)
	}
	return id
}

// fakeVerifier implements EntryVerifier on top of a set of public keys and
// TRC policies. It counts chain lookups (one per verified signature) and TRC
// fetches.
type fakeVerifier struct {
	keys        map[string]crypto.PublicKey
	stored      map[cppki.TRCID]EntryPolicy
	active      []cppki.TRCID
	fetchable   map[cppki.TRCID]EntryPolicy
	grace       bool
	implemented []asn1.ObjectIdentifier

	primaryLookups    int
	additionalLookups map[string]int
	fetches           int
}

func newFakeVerifier(keys ...crypto.Signer) *fakeVerifier {
	v := &fakeVerifier{
		keys:              map[string]crypto.PublicKey{},
		stored:            map[cppki.TRCID]EntryPolicy{},
		fetchable:         map[cppki.TRCID]EntryPolicy{},
		additionalLookups: map[string]int{},
	}
	for _, k := range keys {
		v.keys[string(skid(k.Public()))] = k.Public()
	}
	return v
}

func (v *fakeVerifier) store(active bool, policies ...EntryPolicy) *fakeVerifier {
	for _, p := range policies {
		v.stored[p.TRC] = p
		if active {
			v.active = append([]cppki.TRCID{p.TRC}, v.active...)
		}
	}
	return v
}

func (v *fakeVerifier) lookup(raw []byte) (*cppb.VerificationKeyID, crypto.PublicKey, error) {
	var keyID cppb.VerificationKeyID
	if err := proto.Unmarshal(raw, &keyID); err != nil {
		return nil, nil, err
	}
	pub, ok := v.keys[string(keyID.SubjectKeyId)]
	if !ok {
		return nil, nil, serrors.New("unknown key")
	}
	return &keyID, pub, nil
}

func (v *fakeVerifier) VerifyPrimary(_ context.Context, msg *cryptopb.SignedMessage,
	ad ...[]byte) SignatureResult {

	v.primaryLookups++
	hdr, err := signed.ExtractUnverifiedHeader(msg)
	if err != nil {
		return SignatureResult{Status: SignatureInvalid, Err: err}
	}
	_, pub, err := v.lookup(hdr.VerificationKeyID)
	if err != nil {
		return SignatureResult{Status: SignatureInvalid, Err: err}
	}
	if _, err := signed.Verify(msg, pub, ad...); err != nil {
		return SignatureResult{Status: SignatureInvalid, Err: err}
	}
	return SignatureResult{
		Status:    SignatureValid,
		ChainPath: []*x509.Certificate{{PublicKey: pub}},
	}
}

func (v *fakeVerifier) VerifyAdditional(ctx context.Context, sig *cryptopb.AdditionalSignature,
	label string, parts ...[]byte) SignatureResult {

	hdr, err := signed.ExtractAdditionalHeader(sig)
	if err != nil {
		return SignatureResult{Status: SignatureInvalid, Err: err}
	}
	v.additionalLookups[sigalg.Name(hdr.SignatureAlgorithmOID)]++
	keyID, pub, err := v.lookup(hdr.VerificationKeyID)
	if err != nil {
		return SignatureResult{Status: SignatureInvalid, Err: err}
	}
	id := cppki.TRCID{ISD: addr.IA(keyID.IsdAs).ISD(),
		Base: scrypto.Version(keyID.TrcBase), Serial: scrypto.Version(keyID.TrcSerial)}
	if _, ok := v.stored[id]; !ok {
		if err := v.FetchTRC(ctx, id); err != nil {
			return SignatureResult{Status: SignatureTRCUnavailable, Err: err}
		}
	}
	if !v.stored[id].Algorithms.Allows(hdr.SignatureAlgorithmOID) {
		return SignatureResult{Status: SignatureInvalid, Err: serrors.New("not listed")}
	}
	if _, err := signed.VerifyAdditional(sig, pub, label, parts...); err != nil {
		return SignatureResult{Status: SignatureInvalid, Err: err}
	}
	return SignatureResult{
		Status:    SignatureValid,
		ChainPath: []*x509.Certificate{{PublicKey: pub}},
	}
}

func (v *fakeVerifier) EntryPolicies(_ context.Context, isd addr.ISD) ([]EntryPolicy, error) {
	var r []EntryPolicy
	for _, id := range v.active {
		if id.ISD == isd {
			r = append(r, v.stored[id])
		}
	}
	return r, nil
}

func (v *fakeVerifier) StoredTRCPolicy(_ context.Context, id cppki.TRCID) (
	EntryPolicy, bool, error) {

	p, ok := v.stored[id]
	return p, ok, nil
}

func (v *fakeVerifier) FetchTRC(_ context.Context, id cppki.TRCID) error {
	if _, ok := v.stored[id]; ok {
		return nil
	}
	v.fetches++
	p, ok := v.fetchable[id]
	if !ok {
		return serrors.New("TRC not reachable", "id", id)
	}
	v.stored[id] = p
	if v.grace && len(v.active) > 0 {
		v.active = []cppki.TRCID{id, v.active[0]}
	} else {
		v.active = []cppki.TRCID{id}
	}
	return nil
}

func (v *fakeVerifier) SupportsAlgorithm(oid asn1.ObjectIdentifier) bool {
	if v.implemented == nil {
		return sigalg.Known(oid)
	}
	return slices.ContainsFunc(v.implemented, oid.Equal)
}

func testEntry(local addr.IA) ASEntry {
	return ASEntry{
		Local: local,
		Next:  as111,
		MTU:   1500,
		HopEntry: HopEntry{
			HopField: HopField{ConsEgress: 1, ExpTime: 63,
				MAC: [path.MacLen]byte{1, 2, 3, 4, 5, 6}},
		},
	}
}

type testKeys struct {
	es256, es384, ml65, ml87 crypto.Signer
}

func newTestKeys(t *testing.T) testKeys {
	ec := func(c elliptic.Curve) crypto.Signer {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		require.NoError(t, err)
		return k
	}
	ml := func(p mldsa.Parameters) crypto.Signer {
		k, err := mldsa.GenerateKey(p)
		require.NoError(t, err)
		return k
	}
	return testKeys{
		es256: ec(elliptic.P256()),
		es384: ec(elliptic.P384()),
		ml65:  ml(mldsa.MLDSA65()),
		ml87:  ml(mldsa.MLDSA87()),
	}
}

func (k testKeys) all() []crypto.Signer { return []crypto.Signer{k.es256, k.es384, k.ml65, k.ml87} }

func policy(id cppki.TRCID, required, optional []asn1.ObjectIdentifier,
	suites ...cppki.SignatureSuite) EntryPolicy {

	if suites == nil {
		suites = []cppki.SignatureSuite{cppki.SignatureSuite(required)}
	}
	return EntryPolicy{
		TRC:        id,
		Algorithms: cppki.SignatureAlgorithmPolicy{Required: required, Optional: optional},
		Suites:     suites,
	}
}

func oids(o ...asn1.ObjectIdentifier) []asn1.ObjectIdentifier { return o }

// signEntry creates a one-entry segment for as110.
func signEntry(t *testing.T, primary testSigner, adds ...testSigner) *PathSegment {
	t.Helper()
	ps, err := CreateSegment(time.Now(), 1)
	require.NoError(t, err)
	es := EntrySigners{Primary: primary}
	es.V2 = primary.trc.Serial > 1 ||
		sigalg.FamilyOf(primary.SignatureAlgorithm()) != sigalg.FamilyECDSA
	for _, a := range adds {
		es.Additional = append(es.Additional, a)
	}
	require.NoError(t, ps.AddASEntryMulti(context.Background(), testEntry(as110), es))
	return ps
}

// rewriteHB decodes the HeaderAndBody, applies the modifications and
// re-encodes it, without re-signing.
func rewriteHB(t *testing.T, raw []byte, modHdr func(*cryptopb.Header),
	modBody func([]byte) []byte) []byte {

	t.Helper()
	var hb cryptopb.HeaderAndBody
	require.NoError(t, proto.Unmarshal(raw, &hb))
	if modHdr != nil {
		var h cryptopb.Header
		require.NoError(t, proto.Unmarshal(hb.Header, &h))
		modHdr(&h)
		var err error
		hb.Header, err = proto.Marshal(&h)
		require.NoError(t, err)
	}
	if modBody != nil {
		hb.Body = modBody(hb.Body)
	}
	out, err := proto.Marshal(&hb)
	require.NoError(t, err)
	return out
}

func TestVerifyASEntryMultiSteps(t *testing.T) {
	ctx := context.Background()
	k := newTestKeys(t)
	es256, es384 := sigalg.ECDSAWithSHA256, sigalg.ECDSAWithSHA384
	ml65, ml87 := sigalg.MLDSA65, sigalg.MLDSA87

	polN := policy(trcN, oids(es256, es384, sigalg.ECDSAWithSHA512), nil)
	// Stage 1: required P-384, optional ML-DSA-65.
	polN1 := policy(trcN1, oids(es384), oids(ml65))
	// Stage 2: ML-DSA suite.
	polN1s2 := policy(trcN1, oids(es384), oids(ml65), cppki.SignatureSuite{es384},
		cppki.SignatureSuite{ml65})
	polN2s2 := polN1s2
	polN2s2.TRC = trcN2

	primary := testSigner{key: k.es384, ia: as110, trc: trcN}
	pq := testSigner{key: k.ml65, ia: as110, trc: trcN1}

	t.Run("valid stage 1 entry", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, polN1)
		ps := signEntry(t, primary, pq)
		require.NoError(t, ps.VerifyASEntryMulti(ctx, v, 0))
		assert.Zero(t, v.fetches)
		assert.Equal(t, 1, v.additionalLookups["id-ml-dsa-65"])
	})

	// Step 1: structure.
	structure := map[string]struct {
		mod func(t *testing.T, ps *PathSegment)
		msg string
	}{
		"duplicate additional algorithm": {
			mod: func(t *testing.T, ps *PathSegment) {
				s := ps.ASEntries[0].Signed
				s.AdditionalSignatures = append(s.AdditionalSignatures,
					s.AdditionalSignatures[0])
			},
			msg: "same algorithm",
		},
		"additional with the primary's algorithm": {
			mod: func(t *testing.T, ps *PathSegment) {
				hdr, err := testSigner{key: k.es384, ia: as110, trc: trcN1}.
					EntryHeader(ctx, false, true)
				require.NoError(t, err)
				parts, err := ps.additionalSignatureParts(0)
				require.NoError(t, err)
				a, err := signed.SignAdditional(hdr, k.es384, AdditionalSignatureLabel,
					parts...)
				require.NoError(t, err)
				s := ps.ASEntries[0].Signed
				s.AdditionalSignatures = append(s.AdditionalSignatures, a)
			},
			msg: "same algorithm",
		},
		"non-empty additional body": {
			mod: func(t *testing.T, ps *PathSegment) {
				a := ps.ASEntries[0].Signed.AdditionalSignatures[0]
				a.HeaderAndBody = rewriteHB(t, a.HeaderAndBody, nil,
					func([]byte) []byte { return []byte("junk") })
			},
			msg: "non-empty body",
		},
		"additional with metadata": {
			mod: func(t *testing.T, ps *PathSegment) {
				a := ps.ASEntries[0].Signed.AdditionalSignatures[0]
				a.HeaderAndBody = rewriteHB(t, a.HeaderAndBody,
					func(h *cryptopb.Header) { h.Metadata = []byte("junk") }, nil)
			},
			msg: "non-empty metadata",
		},
		"additional with legacy enum": {
			mod: func(t *testing.T, ps *PathSegment) {
				a := ps.ASEntries[0].Signed.AdditionalSignatures[0]
				a.HeaderAndBody = rewriteHB(t, a.HeaderAndBody, func(h *cryptopb.Header) {
					h.SignatureAlgorithm = pbES384
					h.SignatureAlgorithmOid = nil
				}, nil)
			},
			msg: "SIGNATURE_ALGORITHM_OID",
		},
		"repeated field in primary HeaderAndBody": {
			mod: func(t *testing.T, ps *PathSegment) {
				// A second body field: proto decoders keep the last one.
				s := ps.ASEntries[0].Signed
				s.HeaderAndBody = protowire.AppendTag(s.HeaderAndBody, 2, protowire.BytesType)
				s.HeaderAndBody = protowire.AppendBytes(s.HeaderAndBody, []byte("other"))
			},
			msg: "repeated field",
		},
		"repeated field in primary Header": {
			mod: func(t *testing.T, ps *PathSegment) {
				s := ps.ASEntries[0].Signed
				var hb cryptopb.HeaderAndBody
				require.NoError(t, proto.Unmarshal(s.HeaderAndBody, &hb))
				hb.Header = protowire.AppendTag(hb.Header, 1, protowire.VarintType)
				hb.Header = protowire.AppendVarint(hb.Header, 3)
				var err error
				s.HeaderAndBody, err = proto.Marshal(&hb)
				require.NoError(t, err)
			},
			msg: "repeated field",
		},
		"repeated field in additional HeaderAndBody": {
			mod: func(t *testing.T, ps *PathSegment) {
				a := ps.ASEntries[0].Signed.AdditionalSignatures[0]
				a.HeaderAndBody = protowire.AppendTag(a.HeaderAndBody, 1, protowire.BytesType)
				a.HeaderAndBody = protowire.AppendBytes(a.HeaderAndBody, nil)
			},
			msg: "repeated field",
		},
		"unspecified primary algorithm": {
			mod: func(t *testing.T, ps *PathSegment) {
				s := ps.ASEntries[0].Signed
				s.HeaderAndBody = rewriteHB(t, s.HeaderAndBody, func(h *cryptopb.Header) {
					h.SignatureAlgorithm = pbUnspecified
				}, nil)
			},
			msg: "unknown signature algorithm",
		},
		"unknown primary enum value": {
			mod: func(t *testing.T, ps *PathSegment) {
				s := ps.ASEntries[0].Signed
				s.HeaderAndBody = rewriteHB(t, s.HeaderAndBody, func(h *cryptopb.Header) {
					h.SignatureAlgorithm = 17
				}, nil)
			},
			msg: "unknown signature algorithm",
		},
		"manifest without the additional algorithm": {
			mod: func(t *testing.T, ps *PathSegment) {
				ps.ASEntries[0].Extensions.SignatureManifest = &SignatureManifest{
					Algorithms: oids(es384)}
			},
			msg: "not in manifest",
		},
		"stripped additional signature": {
			mod: func(t *testing.T, ps *PathSegment) {
				ps.ASEntries[0].Signed.AdditionalSignatures = nil
			},
			msg: "listed in manifest is missing",
		},
		"no manifest, additional signature": {
			mod: func(t *testing.T, ps *PathSegment) {
				ps.ASEntries[0].Extensions.SignatureManifest = nil
			},
			msg: "without signature manifest",
		},
	}
	for name, tc := range structure {
		t.Run("step 1: "+name, func(t *testing.T) {
			v := newFakeVerifier(k.all()...).store(true, polN, polN1)
			ps := signEntry(t, primary, pq)
			tc.mod(t, ps)
			err := ps.VerifyASEntryMulti(ctx, v, 0)
			assert.ErrorContains(t, err, "invalid entry structure")
			assert.ErrorContains(t, err, tc.msg)
			assert.Zero(t, v.fetches, "no TRC fetch")
			assert.Zero(t, v.primaryLookups, "no chain lookup")
			assert.Empty(t, v.additionalLookups, "no chain lookup")
		})
	}

	// Step 2: key binding.
	t.Run("step 2: foreign ISD-AS in additional key ID", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, polN1)
		ps := signEntry(t, primary)
		foreign := testSigner{key: k.ml65, ia: as111, trc: trcN1}
		hdr, err := foreign.EntryHeader(ctx, false, true)
		require.NoError(t, err)
		parts, err := ps.additionalSignatureParts(0)
		require.NoError(t, err)
		a, err := signed.SignAdditional(hdr, k.ml65, AdditionalSignatureLabel, parts...)
		require.NoError(t, err)
		ps.ASEntries[0].Signed.AdditionalSignatures = []*cryptopb.AdditionalSignature{a}
		ps.ASEntries[0].Extensions.SignatureManifest = &SignatureManifest{
			Algorithms: oids(es384, ml65)}
		err = ps.VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "different ISD-AS")
		assert.Zero(t, v.fetches)
		assert.Empty(t, v.additionalLookups)
	})
	t.Run("step 2: foreign ISD-AS in primary key ID", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, polN1)
		ps, err := CreateSegment(time.Now(), 1)
		require.NoError(t, err)
		// The signer refuses.
		err = ps.AddASEntryMulti(ctx, testEntry(as110), EntrySigners{
			Primary: testSigner{key: k.es384, ia: as111, trc: trcN}})
		assert.ErrorContains(t, err, "different ISD-AS")
		// Forge it with the legacy signing path.
		ps = signEntry(t, primary)
		s := ps.ASEntries[0].Signed
		s.HeaderAndBody = rewriteHB(t, s.HeaderAndBody, func(h *cryptopb.Header) {
			var id cppb.VerificationKeyID
			require.NoError(t, proto.Unmarshal(h.VerificationKeyId, &id))
			id.IsdAs = uint64(as111)
			h.VerificationKeyId, err = proto.Marshal(&id)
			require.NoError(t, err)
		}, nil)
		assert.ErrorContains(t, ps.VerifyASEntryMulti(ctx, v, 0), "different ISD-AS")
		assert.Zero(t, v.primaryLookups)
	})
	t.Run("step 2: additional key ID TRC does not list the algorithm", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, polN1)
		ps := signEntry(t, primary, testSigner{key: k.ml65, ia: as110, trc: trcN})
		err := ps.VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "does not list the algorithm")
		assert.Zero(t, v.fetches)
		assert.Empty(t, v.additionalLookups)
	})

	// Step 3: policy.
	t.Run("step 3: extra unlisted algorithm rejects", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, polN1)
		ps := signEntry(t, primary, pq, testSigner{key: k.ml87, ia: as110, trc: trcN1})
		// The key ID TRC N+1 lists ML-DSA-87 (step 2 passes), but the only
		// active TRC N+2 does not.
		v.stored[trcN1] = policy(trcN1, oids(es384), oids(ml65, ml87))
		v.active = []cppki.TRCID{trcN2}
		v.stored[trcN2] = polN2s2
		err := ps.VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "not listed")
		assert.ErrorContains(t, err, "id-ml-dsa-87")
		assert.Zero(t, v.fetches, "no key ID references a TRC newer than the latest")
		assert.Zero(t, v.primaryLookups)
		assert.Empty(t, v.additionalLookups)
	})
	t.Run("step 3: unlisted algorithm, fallback fetch succeeds", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN)
		v.fetchable[trcN1] = polN1
		v.grace = true
		ps := signEntry(t, primary, pq)
		require.NoError(t, ps.VerifyASEntryMulti(ctx, v, 0))
		assert.Equal(t, 1, v.fetches)
	})
	t.Run("step 3: unlisted algorithm, fallback fetch fails", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN)
		ps := signEntry(t, primary, pq)
		err := ps.VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "not listed")
		assert.ErrorContains(t, err, "fetching TRC referenced by key ID")
		assert.Equal(t, 1, v.fetches, "exactly one fetch")
		assert.Zero(t, v.primaryLookups)
		assert.Empty(t, v.additionalLookups)
	})
	t.Run("step 3: fetched TRC still does not list it", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN)
		v.fetchable[trcN1] = policy(trcN1, oids(es384), nil)
		ps := signEntry(t, primary, pq)
		err := ps.VerifyASEntryMulti(ctx, v, 0)
		// Step 2 runs again on the fetched TRC.
		assert.ErrorContains(t, err, "does not list the algorithm")
		assert.Equal(t, 1, v.fetches)
	})

	// Step 4: primary.
	t.Run("step 4: primary key must match declared algorithm with manifest", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN)
		// P-384 key, declared ecdsa-with-SHA256: today's verifier accepts it.
		lying := testSigner{key: k.es384, ia: as110, trc: trcN, declared: es256}
		ps, err := CreateSegment(time.Now(), 1)
		require.NoError(t, err)
		require.NoError(t, ps.AddASEntryMulti(ctx, testEntry(as110),
			EntrySigners{Primary: lying, Manifest: true}))
		err = ps.VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "primary key does not match declared algorithm")

		// Without a manifest, today's lenient check applies.
		ps, err = CreateSegment(time.Now(), 1)
		require.NoError(t, err)
		require.NoError(t, ps.AddASEntryMulti(ctx, testEntry(as110),
			EntrySigners{Primary: lying}))
		require.Nil(t, ps.ASEntries[0].Extensions.SignatureManifest)
		require.NoError(t, ps.VerifyASEntryMulti(ctx, v, 0))
	})

	// Step 5: additional signatures.
	t.Run("step 5: unimplemented algorithm causes no lookup and no fetch", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, polN1s2)
		v.implemented = oids(es384)
		// The key ID references a TRC that cannot be fetched.
		ps := signEntry(t, primary, testSigner{key: k.ml65, ia: as110, trc: trcN2})
		require.NoError(t, ps.VerifyASEntryMulti(ctx, v, 0))
		assert.Zero(t, v.fetches)
		assert.Empty(t, v.additionalLookups)
	})
	junk := func(t *testing.T) *PathSegment {
		// An ML-DSA signature of junk bytes whose key ID references a TRC
		// that cannot be fetched.
		ps := signEntry(t, primary, testSigner{key: k.ml65, ia: as110, trc: trcN2})
		a := ps.ASEntries[0].Signed.AdditionalSignatures[0]
		a.Signature = make([]byte, len(a.Signature))
		return ps
	}
	t.Run("step 5: junk signature with unfetchable TRC is not counted", func(t *testing.T) {
		// Stage 2: the junk signature would be needed for the ML-DSA suite.
		v := newFakeVerifier(k.all()...).store(true, polN, polN1s2)
		err := junk(t).VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "signature suites not satisfied")
		// Step 3 passes (ML-DSA-65 is listed), so no fallback fetch; the
		// fetch is the one of step 5.
		assert.Equal(t, 1, v.fetches)
	})
	t.Run("step 5: junk signature with unfetchable TRC, optional only", func(t *testing.T) {
		// Stage 1: not counted, but not needed either.
		v := newFakeVerifier(k.all()...).store(true, polN, polN1)
		require.NoError(t, junk(t).VerifyASEntryMulti(ctx, v, 0))
	})
	t.Run("step 5: required signature with unfetchable TRC rejects", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN,
			policy(trcN1, oids(es384, ml65), nil))
		err := junk(t).VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "required signature not valid")
		assert.ErrorContains(t, err, "trc_unavailable")
	})
	t.Run("step 6: invalid optional signature rejects", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, polN1)
		ps := signEntry(t, primary, pq)
		ps.ASEntries[0].Signed.AdditionalSignatures[0].Signature[3] ^= 0xff
		assert.ErrorContains(t, ps.VerifyASEntryMulti(ctx, v, 0), "optional signature not valid")
	})

	// Steps 3 to 7 per active TRC.
	t.Run("grace period: each active TRC evaluated separately", func(t *testing.T) {
		// N+1 lists ML-DSA-87 as optional, N+2 adds the ML-DSA-65 suite and
		// drops ML-DSA-87. An entry with P-384 and ML-DSA-87 fails step 3
		// under N+2 and step 7 under nothing; under N+1 it passes.
		n1 := policy(trcN1, oids(es384), oids(ml65, ml87))
		v := newFakeVerifier(k.all()...).store(true, polN, n1, polN2s2)
		v.active = []cppki.TRCID{trcN2, trcN1}
		ps := signEntry(t, primary, testSigner{key: k.ml87, ia: as110, trc: trcN1})
		require.NoError(t, ps.VerifyASEntryMulti(ctx, v, 0))
		assert.Equal(t, 1, v.primaryLookups, "results are shared between the runs")
		assert.Equal(t, 1, v.additionalLookups["id-ml-dsa-87"])

		// A P-384-only entry fails N+2's suites, passes N+1.
		ps = signEntry(t, primary)
		ps.ASEntries[0].Extensions.SignatureManifest = nil
		require.NoError(t, ps.VerifyASEntryMulti(ctx, v, 0))

		// After the grace period, only N+2 counts.
		v.active = []cppki.TRCID{trcN2}
		err := ps.VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "signature suites not satisfied")
		ps = signEntry(t, primary, testSigner{key: k.ml87, ia: as110, trc: trcN1})
		err = ps.VerifyASEntryMulti(ctx, v, 0)
		assert.ErrorContains(t, err, "not listed")
	})
	t.Run("one signature satisfies overlapping suites", func(t *testing.T) {
		v := newFakeVerifier(k.all()...).store(true, polN, policy(trcN1, oids(es384),
			oids(ml65), cppki.SignatureSuite{es384}, cppki.SignatureSuite{es384, ml65}))
		require.NoError(t, signEntry(t, primary).VerifyASEntryMulti(ctx, v, 0))
	})
	t.Run("v2 primary with variable-length ECDSA additional signatures", func(t *testing.T) {
		pol := policy(trcN1, oids(es384, ml65), nil, cppki.SignatureSuite{ml65},
			cppki.SignatureSuite{es384})
		v := newFakeVerifier(k.all()...).store(true, polN, pol)
		lengths := map[int]bool{}
		for i := range 32 {
			ps := signEntry(t, testSigner{key: k.ml65, ia: as110, trc: trcN1},
				testSigner{key: k.es384, ia: as110, trc: trcN1})
			hdr, err := signed.ExtractUnverifiedHeader(ps.ASEntries[0].Signed)
			require.NoError(t, err)
			require.Equal(t, signed.SignatureAlgorithmOID, hdr.SignatureAlgorithm)
			lengths[len(ps.ASEntries[0].Signed.AdditionalSignatures[0].Signature)] = true
			require.NoError(t, ps.VerifyASEntryMulti(ctx, v, 0), fmt.Sprint(i))
		}
		assert.Greater(t, len(lengths), 1, "lengths %v", lengths)
	})
}
