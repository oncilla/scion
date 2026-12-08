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

package trust_test

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/private/xtest"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/cppki/pkitest"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/private/storage/db"
	"github.com/scionproto/scion/private/storage/trust/sqlite"
	"github.com/scionproto/scion/private/trust"
)

var (
	es384   = sigalg.ECDSAWithSHA384
	mldsa65 = sigalg.MLDSA65
	iaA     = addr.MustParseIA("1-ff00:0:110")
	iaB     = addr.MustParseIA("1-ff00:0:111")
	iaC     = addr.MustParseIA("1-ff00:0:112")
	iaD     = addr.MustParseIA("2-ff00:0:210")
)

// countingFetcher serves TRCs from a map and counts fetch attempts.
type countingFetcher struct {
	trcs     map[cppki.TRCID]cppki.SignedTRC
	trcCalls atomic.Int64
}

func (f *countingFetcher) Chains(context.Context, trust.ChainQuery,
	net.Addr) ([][]*x509.Certificate, error) {
	return nil, serrors.New("no chains")
}

func (f *countingFetcher) TRC(_ context.Context, id cppki.TRCID,
	_ net.Addr) (cppki.SignedTRC, error) {

	f.trcCalls.Add(1)
	if t, ok := f.trcs[id]; ok {
		return t, nil
	}
	return cppki.SignedTRC{}, serrors.New("TRC not found", "id", id)
}

type allowAll struct{}

func (allowAll) AllowRecursion(net.Addr) error { return nil }

type fixedRouter struct{}

func (fixedRouter) ChooseServer(context.Context, addr.ISD) (net.Addr, error) {
	return &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 1}, nil
}

var worldCounter atomic.Int64

// pkiWorld is a set of ISDs with their PKI in one trust DB.
type pkiWorld struct {
	t       *testing.T
	db      trust.DB
	fetcher *countingFetcher
	keys    map[addr.IA]staticRing
	chains  [][]*x509.Certificate
}

func newWorld(t *testing.T) *pkiWorld {
	name := fmt.Sprintf("%s_%d", xtest.SanitizedName(t), worldCounter.Add(1))
	tdb, err := sqlite.New(name, &db.SqliteConfig{InMemory: true})
	require.NoError(t, err)
	return &pkiWorld{
		t:       t,
		db:      tdb,
		fetcher: &countingFetcher{trcs: map[cppki.TRCID]cppki.SignedTRC{}},
		keys:    map[addr.IA]staticRing{},
	}
}

func (w *pkiWorld) insertTRCs(trcs ...cppki.SignedTRC) {
	for _, trc := range trcs {
		_, err := w.db.InsertTRC(context.Background(), trc)
		require.NoError(w.t, err)
	}
}

// addAS issues certificates for the AS with the given algorithms and stores
// chains and keys.
func (w *pkiWorld) addAS(m *pkitest.Migration, ia addr.IA, algos ...asn1.ObjectIdentifier) {
	for _, a := range algos {
		as, chain := m.IssueAS(w.t, ia, a)
		w.addChain(ia, as, chain)
	}
}

func (w *pkiWorld) addChain(ia addr.IA, as pkitest.Cert, chain []*x509.Certificate) {
	_, err := w.db.InsertChain(context.Background(), chain)
	require.NoError(w.t, err)
	w.keys[ia] = append(w.keys[ia], as.Key)
	w.chains = append(w.chains, chain)
}

func (w *pkiWorld) signers(ia addr.IA) []trust.Signer {
	gen := trust.SignerGen{IA: ia, DB: w.db, KeyRing: w.keys[ia]}
	s, err := gen.Generate(context.Background())
	require.NoError(w.t, err)
	return s
}

func (w *pkiWorld) provider() trust.FetchingProvider {
	return trust.FetchingProvider{
		DB:       w.db,
		Fetcher:  w.fetcher,
		Recurser: allowAll{},
		Router:   fixedRouter{},
	}
}

func (w *pkiWorld) verifier(supported ...asn1.ObjectIdentifier) trust.Verifier {
	v := trust.Verifier{Engine: w.provider()}
	if len(supported) > 0 {
		v.SupportedAlgorithms = supported
	}
	return v
}

func asEntry(local, next addr.IA, in, eg uint16) seg.ASEntry {
	return seg.ASEntry{
		Local: local,
		Next:  next,
		MTU:   1500,
		HopEntry: seg.HopEntry{
			HopField: seg.HopField{ConsIngress: in, ConsEgress: eg, ExpTime: 63,
				MAC: [path.MacLen]byte{1, 2, 3, 4, 5, 6}},
		},
	}
}

// extendNew extends the segment like an upgraded AS: signers selected by the
// policy of its ISD.
func (w *pkiWorld) extendNew(pseg *seg.PathSegment, e seg.ASEntry,
	extra ...asn1.ObjectIdentifier) seg.EntrySigners {

	es, _, err := trust.SelectEntrySigners(w.signers(e.Local),
		cppki.Validity{NotBefore: pseg.Info.Timestamp, NotAfter: time.Now()}, extra)
	require.NoError(w.t, err)
	require.NoError(w.t, pseg.AddASEntryMulti(context.Background(), e, es))
	return es
}

// extendLegacy extends the segment like a draft-15 AS: one ECDSA signature,
// legacy input, no manifest.
func (w *pkiWorld) extendLegacy(pseg *seg.PathSegment, e seg.ASEntry) {
	signers := w.signers(e.Local)
	signer, err := trust.LastExpiring(signers, cppki.Validity{
		NotBefore: pseg.Info.Timestamp, NotAfter: time.Now()})
	require.NoError(w.t, err)
	require.NoError(w.t, pseg.AddASEntry(context.Background(), e, signer))
}

func verifyAll(ctx context.Context, pseg *seg.PathSegment, v trust.Verifier) error {
	for i, e := range pseg.ASEntries {
		bound := v
		bound.BoundIA = e.Local
		if err := pseg.VerifyASEntryMulti(ctx, bound, i); err != nil {
			return serrors.Wrap("entry", err, "idx", i, "ia", e.Local)
		}
	}
	return nil
}

// roundTrip encodes and decodes the segment, as on the wire.
func roundTrip(t *testing.T, pseg *seg.PathSegment) *seg.PathSegment {
	raw, err := proto.Marshal(seg.PathSegmentToPB(pseg))
	require.NoError(t, err)
	pb := seg.PathSegmentToPB(pseg)
	pb.Reset()
	require.NoError(t, proto.Unmarshal(raw, pb))
	out, err := seg.BeaconFromPB(pb)
	if err != nil {
		out, err = seg.SegmentFromPB(pb)
	}
	require.NoError(t, err)
	return out
}

func newSeg(t *testing.T) *seg.PathSegment {
	pseg, err := seg.CreateSegment(time.Now().Add(-time.Minute), 1)
	require.NoError(t, err)
	return pseg
}

// stage1 returns a world in stage 1 of the migration: TRC N+1 with
// required={P-384}, optional={ML-DSA-65} and no suites. A and C are
// upgraded with ECDSA and ML-DSA certificates, B is a draft-15 AS.
func stage1(t *testing.T, opts pkitest.MigrationOptions) (*pkiWorld, *pkitest.Migration) {
	m := pkitest.NewMigration(t, opts)
	w := newWorld(t)
	w.insertTRCs(m.TRCN, m.TRCN1)
	w.addAS(m, iaA, es384, mldsa65)
	w.addAS(m, iaB, es384)
	w.addAS(m, iaC, es384, mldsa65)
	return w, m
}

func walkthroughSegment(t *testing.T, w *pkiWorld) *seg.PathSegment {
	pseg := newSeg(t)
	w.extendNew(pseg, asEntry(iaA, iaB, 0, 1), mldsa65)
	w.extendLegacy(pseg, asEntry(iaB, iaC, 2, 3))
	w.extendNew(pseg, asEntry(iaC, 0, 4, 0), mldsa65)
	return roundTrip(t, pseg)
}

func TestPCBWalkthrough(t *testing.T) {
	ctx := context.Background()
	w, _ := stage1(t, pkitest.MigrationOptions{})
	pseg := walkthroughSegment(t, w)

	// A and C carry an ML-DSA additional signature and a manifest; B is a
	// legacy entry.
	require.Len(t, pseg.ASEntries[0].Signed.AdditionalSignatures, 1)
	assert.Empty(t, pseg.ASEntries[1].Signed.AdditionalSignatures)
	assert.Nil(t, pseg.ASEntries[1].Extensions.SignatureManifest)
	require.Len(t, pseg.ASEntries[2].Signed.AdditionalSignatures, 1)
	assert.Equal(t, []asn1.ObjectIdentifier{es384, mldsa65},
		pseg.ASEntries[2].Extensions.SignatureManifest.Algorithms)

	t.Run("upgraded verifier with ML-DSA", func(t *testing.T) {
		require.NoError(t, verifyAll(ctx, pseg, w.verifier()))
	})
	t.Run("upgraded verifier without ML-DSA", func(t *testing.T) {
		require.NoError(t, verifyAll(ctx, pseg, w.verifier(es384)))
	})
	t.Run("legacy verification of primaries", func(t *testing.T) {
		for i, e := range pseg.ASEntries {
			v := w.verifier()
			v.BoundIA = e.Local
			require.NoError(t, pseg.VerifyASEntry(ctx, v, i))
		}
	})
	t.Run("primary key IDs reference TRC N, additional ones TRC N+1", func(t *testing.T) {
		for _, e := range pseg.ASEntries {
			assert.Equal(t, uint64(1), keyIDSerial(t, e.Signed.HeaderAndBody))
			for _, a := range e.Signed.AdditionalSignatures {
				assert.Equal(t, uint64(2), keyIDSerial(t, a.HeaderAndBody))
			}
		}
	})
	t.Run("C's additional signature covers A's additional signature", func(t *testing.T) {
		tampered := cloneSeg(t, pseg)
		// Replace A's ML-DSA signature with a fresh, valid one: A's entry
		// still verifies, but C's ML-DSA signature covers the old bytes.
		a := tampered.ASEntries[0].Signed.AdditionalSignatures[0]
		resigned := resignAdditional(t, w, tampered, 0, a)
		tampered.ASEntries[0].Signed.AdditionalSignatures[0] = resigned
		v := w.verifier()
		v.BoundIA = iaA
		require.NoError(t, tampered.VerifyASEntryMulti(ctx, v, 0))
		v.BoundIA = iaC
		err := tampered.VerifyASEntryMulti(ctx, v, 2)
		assert.ErrorContains(t, err, "optional signature not valid")
		// A verifier without ML-DSA skips it.
		v = w.verifier(es384)
		v.BoundIA = iaC
		require.NoError(t, tampered.VerifyASEntryMulti(ctx, v, 2))
	})
	t.Run("stage 2: B's entry lacks ML-DSA", func(t *testing.T) {
		w2, _ := stage1(t, pkitest.MigrationOptions{
			Suites: []cppki.SignatureSuite{{es384}, {mldsa65}},
		})
		pseg := walkthroughSegment(t, w2)
		err := verifyAll(ctx, pseg, w2.verifier())
		assert.ErrorContains(t, err, "signature suites not satisfied")
		assert.ErrorContains(t, err, "idx=1")
	})
}

func TestPCBStripAndAdd(t *testing.T) {
	ctx := context.Background()
	w, _ := stage1(t, pkitest.MigrationOptions{})
	pseg := walkthroughSegment(t, w)

	t.Run("stripped additional signature", func(t *testing.T) {
		s := cloneSeg(t, pseg)
		s.ASEntries[0].Signed.AdditionalSignatures = nil
		for _, v := range []trust.Verifier{w.verifier(), w.verifier(es384)} {
			v.BoundIA = iaA
			err := s.VerifyASEntryMulti(ctx, v, 0)
			assert.ErrorContains(t, err, "listed in manifest is missing")
		}
	})
	t.Run("extra uncommitted signature", func(t *testing.T) {
		// Sign an additional ML-DSA-44 signature with a key A holds a
		// certificate for, valid over the right input, but not in A's
		// manifest.
		w2, m2 := stage1(t, pkitest.MigrationOptions{})
		as44, chain44 := m2.IssueASFrom(t, iaA, sigalg.MLDSA44, m2.CAPQ)
		w2.addChain(iaA, as44, chain44)
		pseg := walkthroughSegment(t, w2)
		s := cloneSeg(t, pseg)
		var signer44 trust.Signer
		for _, sg := range w2.signers(iaA) {
			if sg.SignatureAlgorithm().Equal(sigalg.MLDSA44) {
				signer44 = sg
			}
		}
		extra := signAdditionalFor(t, s, 0, signer44)
		s.ASEntries[0].Signed.AdditionalSignatures = append(
			s.ASEntries[0].Signed.AdditionalSignatures, extra)
		v := w2.verifier()
		v.BoundIA = iaA
		assert.ErrorContains(t, s.VerifyASEntryMulti(ctx, v, 0), "not in manifest")
	})
	t.Run("legacy entry with additional signature", func(t *testing.T) {
		s := cloneSeg(t, pseg)
		s.ASEntries[1].Signed.AdditionalSignatures = []*cryptopb.AdditionalSignature{
			s.ASEntries[0].Signed.AdditionalSignatures[0]}
		v := w.verifier()
		v.BoundIA = iaB
		assert.ErrorContains(t, s.VerifyASEntryMulti(ctx, v, 1), "without signature manifest")
	})
}

func TestPCBSuites(t *testing.T) {
	ctx := context.Background()
	t.Run("skipped optional suite", func(t *testing.T) {
		w, _ := stage1(t, pkitest.MigrationOptions{
			Suites: []cppki.SignatureSuite{{es384}, {mldsa65}},
		})
		pseg := newSeg(t)
		es := w.extendNew(pseg, asEntry(iaA, iaC, 0, 1))
		assert.Len(t, es.Additional, 1, "second suite requires ML-DSA")
		w.extendNew(pseg, asEntry(iaC, 0, 2, 0))
		pseg = roundTrip(t, pseg)
		require.NoError(t, verifyAll(ctx, pseg, w.verifier()))
		// The ML-DSA signature satisfies its suite as skipped.
		require.NoError(t, verifyAll(ctx, pseg, w.verifier(es384)))
		// Corrupted ML-DSA: rejected if supported, skipped otherwise.
		s := cloneSeg(t, pseg)
		s.ASEntries[1].Signed.AdditionalSignatures[0].Signature[5] ^= 0xff
		assert.Error(t, verifyAll(ctx, s, w.verifier()))
		require.NoError(t, verifyAll(ctx, s, w.verifier(es384)))
	})
	t.Run("overlapping suites", func(t *testing.T) {
		// {P-384} and {P-384, ML-DSA-65}: one ECDSA signature satisfies
		// both, so no additional signature is needed.
		w, _ := stage1(t, pkitest.MigrationOptions{
			Suites: []cppki.SignatureSuite{{es384}, {es384, mldsa65}},
		})
		pseg := newSeg(t)
		es := w.extendNew(pseg, asEntry(iaA, iaC, 0, 1))
		assert.Empty(t, es.Additional)
		pseg = roundTrip(t, pseg)
		require.NoError(t, verifyAll(ctx, pseg, w.verifier()))
	})
	t.Run("mixed suite", func(t *testing.T) {
		// Required {P-384, ML-DSA-65} in one suite: either satisfies it,
		// and an ML-DSA primary is possible.
		m := pkitest.NewMigration(t, pkitest.MigrationOptions{})
		w := newWorld(t)
		// Re-sign N+1 with both algorithms required, in one suite.
		trc := m.TRCN1.TRC
		trc.Raw = nil
		trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
			Required: []asn1.ObjectIdentifier{es384, mldsa65},
		}
		trc.SignatureSuites = []cppki.SignatureSuite{{mldsa65, es384}}
		n1 := pkitest.SignTRC(t, trc, m.VotersN1...)
		require.NoError(t, n1.Verify(&m.TRCN.TRC))
		w.insertTRCs(m.TRCN, n1)
		w.addAS(m, iaA, mldsa65)
		pseg := newSeg(t)
		es := w.extendNew(pseg, asEntry(iaA, iaC, 0, 1))
		assert.True(t, es.V2, "ML-DSA primary uses the v2 encoding")
		pseg = roundTrip(t, pseg)
		require.NoError(t, verifyAll(ctx, pseg, w.verifier()))
	})
	t.Run("mixed chain does not count (SUITE-7)", func(t *testing.T) {
		w, m := stage1(t, pkitest.MigrationOptions{
			Suites: []cppki.SignatureSuite{{es384}, {mldsa65}},
		})
		// D in ISD 1 has an ECDSA AS certificate issued by the ML-DSA CA
		// (violates SUITE-6), and a proper ML-DSA chain.
		iaE := addr.MustParseIA("1-ff00:0:113")
		as, chain := m.IssueASFrom(t, iaE, es384, m.CAPQ)
		w.addChain(iaE, as, chain)
		w.addAS(m, iaE, mldsa65)
		pseg := newSeg(t)
		_, _, err := trust.SelectEntrySigners(w.signers(iaE),
			cppki.Validity{NotBefore: pseg.Info.Timestamp, NotAfter: time.Now()}, nil)
		assert.ErrorContains(t, err, "first signature suite")

		// Force it: sign with the mixed chain as primary.
		var primary, pq trust.Signer
		for _, s := range w.signers(iaE) {
			if s.SignatureAlgorithm().Equal(es384) {
				primary = s
			} else {
				pq = s
			}
		}
		require.NoError(t, pseg.AddASEntryMulti(ctx, asEntry(iaE, iaC, 0, 1), seg.EntrySigners{
			Primary: primary, Additional: []seg.EntrySigner{pq}}))
		pseg = roundTrip(t, pseg)
		err = verifyAll(ctx, pseg, w.verifier())
		assert.ErrorContains(t, err, "signature suites not satisfied")
	})
	t.Run("SUITE-6 issuance check", func(t *testing.T) {
		suites := []cppki.SignatureSuite{{es384}, {mldsa65}}
		assert.Error(t, cppki.CheckIssuance(suites, mldsa65, es384))
		assert.NoError(t, cppki.CheckIssuance(suites, es384, es384))
		assert.NoError(t, cppki.CheckIssuance([]cppki.SignatureSuite{{es384, mldsa65}},
			mldsa65, es384))
	})
}

func TestPCBV2Primary(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	// TRC N expired: the pin has ended.
	expired := pkitest.MigrationOptions{
		TRCNValidity: pkitest.Validity(now.Add(-48*time.Hour), 47*time.Hour),
		Suites:       []cppki.SignatureSuite{{es384}, {mldsa65}},
	}
	w, _ := stage1(t, expired)
	pseg := newSeg(t)
	es := w.extendNew(pseg, asEntry(iaA, iaC, 0, 1))
	require.True(t, es.V2)
	w.extendNew(pseg, asEntry(iaC, 0, 2, 0))
	pseg = roundTrip(t, pseg)

	hdr, err := signed.ExtractUnverifiedHeader(pseg.ASEntries[0].Signed)
	require.NoError(t, err)
	assert.Equal(t, signed.SignatureAlgorithmOID, hdr.SignatureAlgorithm)
	assert.Equal(t, es384, hdr.SignatureAlgorithmOID)
	assert.Equal(t, uint64(2), keyIDSerial(t, pseg.ASEntries[0].Signed.HeaderAndBody))
	require.NoError(t, verifyAll(ctx, pseg, w.verifier()))
	require.NoError(t, verifyAll(ctx, pseg, w.verifier(es384)))

	t.Run("v2 primary covers own additional signatures", func(t *testing.T) {
		s := cloneSeg(t, pseg)
		a := s.ASEntries[1].Signed.AdditionalSignatures[0]
		s.ASEntries[1].Signed.AdditionalSignatures[0] = resignAdditional(t, w, s, 1, a)
		v := w.verifier(es384)
		v.BoundIA = iaC
		// Even a verifier without ML-DSA notices: the primary breaks.
		err := s.VerifyASEntryMulti(ctx, v, 1)
		assert.ErrorContains(t, err, "primary signature")
	})
	t.Run("legacy primary does not cover own additional signatures", func(t *testing.T) {
		w, _ := stage1(t, pkitest.MigrationOptions{
			Suites: []cppki.SignatureSuite{{es384}, {mldsa65}},
		})
		pseg := newSeg(t)
		w.extendNew(pseg, asEntry(iaA, iaC, 0, 1))
		s := roundTrip(t, pseg)
		a := s.ASEntries[0].Signed.AdditionalSignatures[0]
		s.ASEntries[0].Signed.AdditionalSignatures[0] = resignAdditional(t, w, s, 0, a)
		v := w.verifier()
		v.BoundIA = iaA
		require.NoError(t, s.VerifyASEntryMulti(ctx, v, 0))
	})
	t.Run("legacy and v2 entries mixed", func(t *testing.T) {
		pseg := newSeg(t)
		w.extendNew(pseg, asEntry(iaA, iaB, 0, 1))
		// B is a draft-15 AS in the same ISD; its primary references N+1
		// here since TRC N is expired.
		w.extendLegacy(pseg, asEntry(iaB, iaC, 2, 3))
		w.extendNew(pseg, asEntry(iaC, 0, 4, 0))
		pseg = roundTrip(t, pseg)
		v := w.verifier()
		for i, e := range pseg.ASEntries {
			v.BoundIA = e.Local
			err := pseg.VerifyASEntryMulti(ctx, v, i)
			if e.Local == iaB {
				// Stage 2: B lacks ML-DSA.
				assert.ErrorContains(t, err, "signature suites not satisfied")
				continue
			}
			require.NoError(t, err, "entry %d", i)
		}
	})
	t.Run("additional signatures cover the body", func(t *testing.T) {
		v := w.verifier()
		v.BoundIA = iaA
		s := cloneSeg(t, pseg)
		a := s.ASEntries[0].Signed.AdditionalSignatures[0]
		r := v.VerifyAdditional(ctx, a, seg.AdditionalSignatureLabel,
			additionalInput(t, s, 0)...)
		require.Equal(t, seg.SignatureValid, r.Status, "%v", r.Err)

		// Flip one byte of the body; the header stays as it is.
		rewritePrimary(t, s.ASEntries[0].Signed, nil, func(b []byte) []byte {
			b = slices.Clone(b)
			b[len(b)/2] ^= 0x01
			return b
		})
		r = v.VerifyAdditional(ctx, a, seg.AdditionalSignatureLabel,
			additionalInput(t, s, 0)...)
		assert.Equal(t, seg.SignatureInvalid, r.Status)
		assert.Error(t, s.VerifyASEntryMulti(ctx, v, 0))
	})
	t.Run("primary header change breaks only the primary", func(t *testing.T) {
		v := w.verifier()
		v.BoundIA = iaA
		for name, mod := range map[string]func(h *cryptopb.Header){
			"timestamp": func(h *cryptopb.Header) { h.Timestamp.Seconds++ },
			"key ID": func(h *cryptopb.Header) {
				var id cppb.VerificationKeyID
				require.NoError(t, proto.Unmarshal(h.VerificationKeyId, &id))
				id.SubjectKeyId = slices.Clone(id.SubjectKeyId)
				id.SubjectKeyId[0] ^= 0x01
				raw, err := proto.Marshal(&id)
				require.NoError(t, err)
				h.VerificationKeyId = raw
			},
		} {
			t.Run(name, func(t *testing.T) {
				s := cloneSeg(t, pseg)
				rewritePrimary(t, s.ASEntries[0].Signed, mod, nil)
				for _, a := range s.ASEntries[0].Signed.AdditionalSignatures {
					r := v.VerifyAdditional(ctx, a, seg.AdditionalSignatureLabel,
						additionalInput(t, s, 0)...)
					assert.Equal(t, seg.SignatureValid, r.Status, "%v", r.Err)
				}
				err := s.VerifyASEntryMulti(ctx, v, 0)
				assert.ErrorContains(t, err, "primary signature")
			})
		}
	})
	t.Run("v2 primary with ECDSA additional of varying DER length", func(t *testing.T) {
		// ML-DSA primary (v2) and an ECDSA P-384 additional signature. DER
		// signatures vary in length; every entry signs in one pass and
		// verifies.
		m := pkitest.NewMigration(t, expired)
		trc := m.TRCN1.TRC
		trc.Raw = nil
		trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
			Required: []asn1.ObjectIdentifier{es384, mldsa65},
		}
		trc.SignatureSuites = []cppki.SignatureSuite{{mldsa65}, {es384}}
		n1 := pkitest.SignTRC(t, trc, m.VotersN1...)
		w := newWorld(t)
		w.insertTRCs(m.TRCN, n1)
		w.addAS(m, iaA, es384, mldsa65)
		w.addAS(m, iaC, es384, mldsa65)
		lengths := map[int]bool{}
		for range 24 {
			pseg := newSeg(t)
			es := w.extendNew(pseg, asEntry(iaA, iaC, 0, 1))
			require.True(t, es.V2)
			require.Equal(t, mldsa65, es.Primary.SignatureAlgorithm())
			es = w.extendNew(pseg, asEntry(iaC, 0, 2, 0))
			require.True(t, es.V2)
			pseg = roundTrip(t, pseg)
			for _, e := range pseg.ASEntries {
				require.Len(t, e.Signed.AdditionalSignatures, 1)
				lengths[len(e.Signed.AdditionalSignatures[0].Signature)] = true
			}
			require.NoError(t, verifyAll(ctx, pseg, w.verifier()))
		}
		// P-384 DER signatures are 102 to 104 bytes; with 48 signatures
		// more than one length shows up with overwhelming probability.
		assert.Greater(t, len(lengths), 1, "lengths %v", lengths)
	})
}

// rewritePrimary replaces the header and/or the body of the primary
// HeaderAndBody without re-signing.
func rewritePrimary(t *testing.T, msg *cryptopb.SignedMessage,
	modHdr func(*cryptopb.Header), modBody func([]byte) []byte) {

	t.Helper()
	var hb cryptopb.HeaderAndBody
	require.NoError(t, proto.Unmarshal(msg.HeaderAndBody, &hb))
	if modHdr != nil {
		var h cryptopb.Header
		require.NoError(t, proto.Unmarshal(hb.Header, &h))
		modHdr(&h)
		raw, err := proto.Marshal(&h)
		require.NoError(t, err)
		hb.Header = raw
	}
	if modBody != nil {
		hb.Body = modBody(hb.Body)
	}
	raw, err := proto.Marshal(&hb)
	require.NoError(t, err)
	msg.HeaderAndBody = raw
}

func TestPCBCrossISD(t *testing.T) {
	ctx := context.Background()
	// ISD 1 in stage 2, ISD 2 never adopts the new fields.
	w, _ := stage1(t, pkitest.MigrationOptions{
		Suites: []cppki.SignatureSuite{{es384}, {mldsa65}},
	})
	m2 := pkitest.NewMigration(t, pkitest.MigrationOptions{Core: iaD,
		ECDSA: sigalg.ECDSAWithSHA256})
	w.insertTRCs(m2.TRCN)
	w.addAS(m2, iaD, sigalg.ECDSAWithSHA256)

	pseg := newSeg(t)
	w.extendNew(pseg, asEntry(iaA, iaD, 0, 1))
	es := w.extendNew(pseg, asEntry(iaD, 0, 2, 0))
	assert.Empty(t, es.Additional)
	assert.False(t, es.V2)
	assert.False(t, es.Manifest)
	pseg = roundTrip(t, pseg)
	assert.Nil(t, pseg.ASEntries[1].Extensions.SignatureManifest,
		"ISD 2 entries are produced exactly as before")
	require.NoError(t, verifyAll(ctx, pseg, w.verifier()))

	// The ISD 2 entry is checked against ISD 2's policy, not ISD 1's.
	v := w.verifier()
	pols, err := v.EntryPolicies(ctx, 2)
	require.NoError(t, err)
	require.Len(t, pols, 1)
	assert.Len(t, pols[0].Suites, 1)
	// An ISD 1 entry with only ECDSA fails ISD 1's policy.
	pseg2 := newSeg(t)
	w.extendLegacy(pseg2, asEntry(iaB, iaD, 0, 1))
	w.extendNew(pseg2, asEntry(iaD, 0, 2, 0))
	err = verifyAll(ctx, roundTrip(t, pseg2), w.verifier())
	assert.ErrorContains(t, err, "idx=0")
}

func TestPCBGracePeriod(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		notBefore time.Duration
		grace     time.Duration
		valid     bool
	}{
		"in grace period, old policy accepted": {
			notBefore: -time.Hour, grace: 24 * time.Hour, valid: true,
		},
		"after grace period, only new policy": {
			notBefore: -2 * time.Hour, grace: time.Hour, valid: false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, m := stage1(t, pkitest.MigrationOptions{})
			// B (legacy) signs an entry under stage 1.
			pseg := newSeg(t)
			w.extendLegacy(pseg, asEntry(iaB, iaC, 0, 1))
			pseg = roundTrip(t, pseg)
			require.NoError(t, verifyAll(ctx, pseg, w.verifier()))

			// TRC N+2 adds the ML-DSA suite (sensitive update).
			trc := m.TRCN1.TRC
			trc.Raw = nil
			trc.ID.Serial = 3
			trc.Votes = []int{0, 1, 5, 6}
			trc.Validity = pkitest.Validity(time.Now().Add(tc.notBefore), 300*24*time.Hour)
			trc.GracePeriod = tc.grace
			trc.SignatureSuites = []cppki.SignatureSuite{{es384}, {mldsa65}}
			n2 := pkitest.SignTRC(t, trc, m.S1, m.S2, m.S1PQ, m.S2PQ)
			require.NoError(t, n2.Verify(&m.TRCN1.TRC))
			w.insertTRCs(n2)

			err := verifyAll(ctx, pseg, w.verifier())
			if tc.valid {
				require.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, "signature suites not satisfied")
			}
		})
	}
}

func TestPCBTRCUnavailable(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		required bool
		valid    bool
	}{
		"optional signature skipped": {required: false, valid: true},
		"required signature fails":   {required: true, valid: false},
	} {
		t.Run(name, func(t *testing.T) {
			// The signer knows TRC N+1, the verifier only TRC N, and N+1
			// cannot be fetched.
			m := pkitest.NewMigration(t, pkitest.MigrationOptions{})
			n1 := m.TRCN1
			if tc.required {
				trc := n1.TRC
				trc.Raw = nil
				trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
					Required: []asn1.ObjectIdentifier{es384, mldsa65},
				}
				n1 = pkitest.SignTRC(t, trc, m.VotersN1...)
			}
			signerW := newWorld(t)
			signerW.insertTRCs(m.TRCN, n1)
			signerW.addAS(m, iaA, es384, mldsa65)
			pseg := newSeg(t)
			signerW.extendNew(pseg, asEntry(iaA, iaC, 0, 1), mldsa65)
			pseg = roundTrip(t, pseg)

			verifierW := newWorld(t)
			verifierW.insertTRCs(m.TRCN)
			// Chains of A are known to the verifier.
			for _, c := range signerW.chains {
				_, err := verifierW.db.InsertChain(ctx, c)
				require.NoError(t, err)
			}
			v := verifierW.verifier()
			v.BoundIA = iaA
			// With only TRC N, ML-DSA is not listed: step 3 tries the one
			// fallback fetch of N+1, which fails, and rejects the entry.
			err := pseg.VerifyASEntryMulti(ctx, v, 0)
			assert.ErrorContains(t, err, "not listed")
			assert.ErrorContains(t, err, "fetching TRC referenced by key ID")
			assert.EqualValues(t, 1, verifierW.fetcher.trcCalls.Load())

			// To exercise the TRC availability rule of step 5, give the
			// verifier the policy of N+1 as the active policy (as during
			// a grace period in which it lacks the TRC the key ID
			// references).
			pv := policyOverride{Verifier: v, policy: seg.PolicyFromTRC(&n1.TRC)}
			r := pv.VerifyAdditional(ctx, pseg.ASEntries[0].Signed.AdditionalSignatures[0],
				seg.AdditionalSignatureLabel, pseg.ASEntries[0].Signed.HeaderAndBody,
				pseg.Info.Raw)
			assert.Equal(t, seg.SignatureTRCUnavailable, r.Status)
			assert.Positive(t, verifierW.fetcher.trcCalls.Load())
			err = pseg.VerifyASEntryMulti(ctx, pv, 0)
			if tc.valid {
				require.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, "required signature not valid")
			}
		})
	}
}

func TestPCBUnlistedAlgorithm(t *testing.T) {
	ctx := context.Background()
	// The signer knows TRC N+1 (stage 1), the verifier only TRC N, under
	// which ML-DSA is not listed.
	m := pkitest.NewMigration(t, pkitest.MigrationOptions{})
	signerW := newWorld(t)
	signerW.insertTRCs(m.TRCN, m.TRCN1)
	signerW.addAS(m, iaA, es384, mldsa65)
	pseg := newSeg(t)
	signerW.extendNew(pseg, asEntry(iaA, iaC, 0, 1), mldsa65)
	pseg = roundTrip(t, pseg)

	verifierWorld := func(t *testing.T) *pkiWorld {
		w := newWorld(t)
		w.insertTRCs(m.TRCN)
		for _, c := range signerW.chains {
			_, err := w.db.InsertChain(ctx, c)
			require.NoError(t, err)
		}
		return w
	}

	t.Run("fallback fetch of the TRC the key ID references", func(t *testing.T) {
		w := verifierWorld(t)
		w.fetcher.trcs[m.TRCN1.TRC.ID] = m.TRCN1
		v := w.verifier()
		v.BoundIA = iaA
		require.NoError(t, pseg.VerifyASEntryMulti(ctx, v, 0))
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())
		// N+1 is stored now.
		require.NoError(t, pseg.VerifyASEntryMulti(ctx, v, 0))
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())
	})
	t.Run("verifier without ML-DSA still needs the TRC that lists it", func(t *testing.T) {
		w := verifierWorld(t)
		v := w.verifier(es384)
		v.BoundIA = iaA
		assert.ErrorContains(t, pseg.VerifyASEntryMulti(ctx, v, 0), "not listed")
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())
	})
	t.Run("negative cache: one fetch for repeated verifications", func(t *testing.T) {
		w := verifierWorld(t)
		p := w.provider()
		p.FailedTRCFetches = trust.NewTRCFetchFailures(time.Minute)
		v := trust.Verifier{Engine: p, BoundIA: iaA}
		for range 3 {
			assert.ErrorContains(t, pseg.VerifyASEntryMulti(ctx, v, 0), "not listed")
		}
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())
	})
	t.Run("unlisted algorithm in the latest TRC, no newer key ID", func(t *testing.T) {
		// Both TRCs known, but the entry carries ML-DSA-44, which no TRC
		// lists. Its key ID references N+1, the latest: no fetch.
		w2, m2 := stage1(t, pkitest.MigrationOptions{})
		as44, chain44 := m2.IssueASFrom(t, iaA, sigalg.MLDSA44, m2.CAPQ)
		w2.addChain(iaA, as44, chain44)
		var signers []trust.Signer
		for _, s := range w2.signers(iaA) {
			if !s.SignatureAlgorithm().Equal(mldsa65) {
				signers = append(signers, s)
			}
		}
		var primary, extra trust.Signer
		for _, s := range signers {
			if s.SignatureAlgorithm().Equal(es384) {
				primary = s
			} else {
				extra = s
			}
		}
		pseg := newSeg(t)
		require.NoError(t, pseg.AddASEntryMulti(ctx, asEntry(iaA, iaC, 0, 1),
			seg.EntrySigners{Primary: primary, Additional: []seg.EntrySigner{extra}}))
		pseg = roundTrip(t, pseg)
		v := w2.verifier()
		v.BoundIA = iaA
		err := pseg.VerifyASEntryMulti(ctx, v, 0)
		// Step 2 already rejects: the key ID TRC N+1 does not list it.
		assert.ErrorContains(t, err, "does not list the algorithm")
		assert.Zero(t, w2.fetcher.trcCalls.Load())
	})
}

func TestPCBKeyBinding(t *testing.T) {
	ctx := context.Background()
	w, m := stage1(t, pkitest.MigrationOptions{})
	var primary, pq trust.Signer
	for _, s := range w.signers(iaA) {
		if s.SignatureAlgorithm().Equal(es384) {
			primary = s
		} else {
			pq = s
		}
	}

	t.Run("additional key ID references a TRC without the algorithm", func(t *testing.T) {
		// The additional signature references TRC N, which does not list
		// ML-DSA.
		bad := pq
		bad.LatestTRC = m.TRCN.TRC
		pseg := newSeg(t)
		require.NoError(t, pseg.AddASEntryMulti(ctx, asEntry(iaA, iaC, 0, 1),
			seg.EntrySigners{Primary: primary, Additional: []seg.EntrySigner{bad}}))
		pseg = roundTrip(t, pseg)
		v := w.verifier()
		v.BoundIA = iaA
		assert.ErrorContains(t, pseg.VerifyASEntryMulti(ctx, v, 0),
			"does not list the algorithm")
		// VerifyAdditional checks it too, for TRCs fetched in step 5.
		r := v.VerifyAdditional(ctx, pseg.ASEntries[0].Signed.AdditionalSignatures[0],
			seg.AdditionalSignatureLabel, additionalInput(t, pseg, 0)...)
		assert.Equal(t, seg.SignatureInvalid, r.Status)
		assert.ErrorContains(t, r.Err, "does not list the algorithm")
	})
	t.Run("signer selection uses a key ID TRC that lists the algorithm", func(t *testing.T) {
		bad := pq
		bad.LatestTRC = m.TRCN.TRC
		es, _, err := trust.SelectEntrySigners([]trust.Signer{primary, bad},
			cppki.Validity{NotBefore: time.Now(), NotAfter: time.Now()},
			[]asn1.ObjectIdentifier{mldsa65})
		require.NoError(t, err)
		assert.Empty(t, es.Additional)
	})
	t.Run("signer refuses a key ID of another AS", func(t *testing.T) {
		pseg := newSeg(t)
		other := w.signers(iaC)[0]
		err := pseg.AddASEntryMulti(ctx, asEntry(iaA, iaC, 0, 1),
			seg.EntrySigners{Primary: other})
		assert.ErrorContains(t, err, "different ISD-AS")
	})
}

// policyOverride replaces the policy of the active TRCs.
type policyOverride struct {
	trust.Verifier
	policy seg.EntryPolicy
}

func (p policyOverride) EntryPolicies(context.Context, addr.ISD) ([]seg.EntryPolicy, error) {
	return []seg.EntryPolicy{p.policy}, nil
}

func keyIDSerial(t *testing.T, hdrAndBody []byte) uint64 {
	t.Helper()
	hdr, err := signed.ExtractUnverifiedHeader(&cryptopb.SignedMessage{HeaderAndBody: hdrAndBody})
	require.NoError(t, err)
	var keyID cppb.VerificationKeyID
	require.NoError(t, proto.Unmarshal(hdr.VerificationKeyID, &keyID))
	return keyID.TrcSerial
}

func cloneSeg(t *testing.T, pseg *seg.PathSegment) *seg.PathSegment {
	return roundTrip(t, pseg)
}

// resignAdditional creates a new additional signature with the same key and
// header as a, over the same input. It is valid for the entry, but differs
// in its bytes (ML-DSA signing is randomized).
// additionalInput returns the parts of the additional signature input of the
// entry at idx (after the label): the entry's body as transmitted, the segment
// info and all earlier entries with all their signatures.
func additionalInput(t *testing.T, pseg *seg.PathSegment, idx int) [][]byte {
	t.Helper()
	body, err := signed.ExtractUnverifiedBody(pseg.ASEntries[idx].Signed)
	require.NoError(t, err)
	return append([][]byte{body, pseg.Info.Raw}, previousParts(pseg, idx)...)
}

func resignAdditional(t *testing.T, w *pkiWorld, pseg *seg.PathSegment, idx int,
	a *cryptopb.AdditionalSignature) *cryptopb.AdditionalSignature {

	hdr, err := signed.ExtractAdditionalHeader(a)
	require.NoError(t, err)
	for _, s := range w.signers(pseg.ASEntries[idx].Local) {
		if !s.SignatureAlgorithm().Equal(hdr.SignatureAlgorithmOID) {
			continue
		}
		parts := additionalInput(t, pseg, idx)
		out, err := signed.SignAdditional(*hdr, s.PrivateKey, seg.AdditionalSignatureLabel,
			parts...)
		require.NoError(t, err)
		require.NotEqual(t, a.Signature, out.Signature)
		return out
	}
	t.Fatalf("no signer")
	return nil
}

func signAdditionalFor(t *testing.T, pseg *seg.PathSegment, idx int,
	s trust.Signer) *cryptopb.AdditionalSignature {

	hdr, err := s.EntryHeader(context.Background(), false, true)
	require.NoError(t, err)
	parts := additionalInput(t, pseg, idx)
	out, err := signed.SignAdditional(hdr, s.PrivateKey, seg.AdditionalSignatureLabel, parts...)
	require.NoError(t, err)
	return out
}

func previousParts(pseg *seg.PathSegment, idx int) [][]byte {
	var parts [][]byte
	for j := range idx {
		s := pseg.ASEntries[j].Signed
		parts = append(parts, s.HeaderAndBody, s.Signature)
		for _, a := range s.AdditionalSignatures {
			parts = append(parts, a.HeaderAndBody, a.Signature)
		}
	}
	return parts
}
