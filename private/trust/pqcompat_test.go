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

//go:build pqcompat

// The pqcompat tests are the new side of the compatibility harness in
// tools/pqcompat. They exchange golden files with an unmodified checkout
// through the directory in $PQCOMPAT_DIR. Run tools/pqcompat/run.sh.

package trust_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/cppki/pkitest"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/private/trust"
)

// compatMaterial describes the files written by TestPQCompatGenerate.
type compatMaterial struct {
	TRCs []string `json:"trcs"`
	// Keys maps IA to a list of {chain, key} file pairs.
	Keys map[string][]compatKey `json:"keys"`
}

type compatKey struct {
	Algorithm string `json:"algorithm"`
	Chain     string `json:"chain"`
	Key       string `json:"key"`
}

func compatDir(t *testing.T) string {
	d := os.Getenv("PQCOMPAT_DIR")
	if d == "" {
		t.Skip("PQCOMPAT_DIR not set")
	}
	return d
}

func writeFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o644))
}

func writeSegment(t *testing.T, dir, name string, pseg *seg.PathSegment) {
	t.Helper()
	raw, err := proto.Marshal(seg.PathSegmentToPB(pseg))
	require.NoError(t, err)
	writeFile(t, dir, name, raw)
}

func readSegment(t *testing.T, dir, name string) *seg.PathSegment {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	var pb cppb.PathSegment
	require.NoError(t, proto.Unmarshal(raw, &pb))
	pseg, err := seg.BeaconFromPB(&pb)
	require.NoError(t, err)
	return pseg
}

// TestPQCompatGenerate writes the PKI and the segments for the old side:
//
//   - seg_a.pb: originated by A (upgraded) in stage 1 of the migration, with
//     an ML-DSA-65 additional signature. The primary key ID is pinned to TRC
//     N; the additional key ID references TRC N+1 (cases B and C1).
//   - seg_unpinned.pb: the same, but the primary key ID references TRC N+1,
//     i.e. a signer without the pin (case C2).
func TestPQCompatGenerate(t *testing.T) {
	dir := compatDir(t)
	m := pkitest.NewMigration(t, pkitest.MigrationOptions{})
	w := newWorld(t)
	w.insertTRCs(m.TRCN, m.TRCN1)

	mat := compatMaterial{Keys: map[string][]compatKey{}}
	for i, trc := range []cppki.SignedTRC{m.TRCN, m.TRCN1} {
		raw, err := trc.Encode()
		require.NoError(t, err)
		name := []string{"trc_n.der", "trc_n1.der"}[i]
		writeFile(t, dir, name, raw)
		mat.TRCs = append(mat.TRCs, name)
	}
	for _, x := range []struct {
		ia    addr.IA
		algos []asn1.ObjectIdentifier
	}{
		{iaA, []asn1.ObjectIdentifier{es384, mldsa65}},
		{iaB, []asn1.ObjectIdentifier{es384}},
		{iaC, []asn1.ObjectIdentifier{es384, mldsa65}},
	} {
		for _, algo := range x.algos {
			as, chain := m.IssueAS(t, x.ia, algo)
			w.addChain(x.ia, as, chain)
			base := x.ia.String() + "_" + sigalg.Name(algo)
			var pemChain []byte
			for _, c := range chain {
				pemChain = append(pemChain,
					pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
			}
			writeFile(t, dir, base+".pem", pemChain)
			rawKey, err := x509.MarshalPKCS8PrivateKey(as.Key)
			require.NoError(t, err)
			writeFile(t, dir, base+".key",
				pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: rawKey}))
			mat.Keys[x.ia.String()] = append(mat.Keys[x.ia.String()], compatKey{
				Algorithm: sigalg.Name(algo), Chain: base + ".pem", Key: base + ".key",
			})
		}
	}
	// TRC N+1 with the new fields but only ECDSA certificates (case 5b): it
	// separates the effect of fields [2]/[3] from that of ML-DSA
	// certificates on old decoders.
	ecSigned := m.ECDSAOnlyUpdate
	require.NoError(t, ecSigned.Verify(&m.TRCN.TRC))
	rawEC, err := ecSigned.Encode()
	require.NoError(t, err)
	writeFile(t, dir, "trc_n1_ecdsa_only.der", rawEC)

	raw, err := json.MarshalIndent(mat, "", "  ")
	require.NoError(t, err)
	writeFile(t, dir, "material.json", raw)

	pseg := newSeg(t)
	es := w.extendNew(pseg, asEntry(iaA, iaB, 0, 1), mldsa65)
	require.False(t, es.V2, "stage 1: pinned legacy primary")
	pseg = roundTrip(t, pseg)
	require.Len(t, pseg.ASEntries[0].Signed.AdditionalSignatures, 1)
	assert.Equal(t, uint64(1), keyIDSerial(t, pseg.ASEntries[0].Signed.HeaderAndBody))
	assert.Equal(t, uint64(2),
		keyIDSerial(t, pseg.ASEntries[0].Signed.AdditionalSignatures[0].HeaderAndBody))
	require.NoError(t, verifyAll(context.Background(), pseg, w.verifier()))
	writeSegment(t, dir, "seg_a.pb", pseg)

	// Unpinned: the primary references TRC N+1, like today's signer.
	signers := w.signers(iaA)
	for i := range signers {
		signers[i].TRCID = m.TRCN1.TRC.ID
	}
	sel, _, err := trust.SelectEntrySigners(signers,
		cppki.Validity{NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now()},
		[]asn1.ObjectIdentifier{mldsa65})
	require.NoError(t, err)
	unpinned := newSeg(t)
	require.NoError(t, unpinned.AddASEntryMulti(context.Background(),
		asEntry(iaA, iaB, 0, 1), sel))
	unpinned = roundTrip(t, unpinned)
	assert.Equal(t, uint64(2), keyIDSerial(t, unpinned.ASEntries[0].Signed.HeaderAndBody))
	require.NoError(t, verifyAll(context.Background(), unpinned, w.verifier()))
	writeSegment(t, dir, "seg_unpinned.pb", unpinned)

	// Case 5b: the ISD's newest ECDSA-only TRC is the one with the new
	// fields; it is TRC N for the pin, so the key ID references serial 2.
	wEC := newWorld(t)
	wEC.insertTRCs(m.TRCN, m.ECDSAOnlyUpdate)
	wEC.addAS(m, iaA, es384)
	ecSeg := newSeg(t)
	ecES := wEC.extendNew(ecSeg, asEntry(iaA, iaB, 0, 1))
	require.False(t, ecES.V2, "key ID TRC is ECDSA-only: legacy primary")
	ecSeg = roundTrip(t, ecSeg)
	assert.Equal(t, uint64(2), keyIDSerial(t, ecSeg.ASEntries[0].Signed.HeaderAndBody))
	require.NoError(t, verifyAll(context.Background(), ecSeg, wEC.verifier()))
	ecChains := filepath.Join(dir, "chain_ecdsa_only_update.pem")
	var pemChain []byte
	for _, c := range wEC.chains[0] {
		pemChain = append(pemChain,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	require.NoError(t, os.WriteFile(ecChains, pemChain, 0o644))
	writeSegment(t, dir, "seg_pin_ecdsa_only.pb", ecSeg)
}

// loadCompatWorld rebuilds the world written by TestPQCompatGenerate.
func loadCompatWorld(t *testing.T, dir string) *pkiWorld {
	raw, err := os.ReadFile(filepath.Join(dir, "material.json"))
	require.NoError(t, err)
	var mat compatMaterial
	require.NoError(t, json.Unmarshal(raw, &mat))
	w := newWorld(t)
	for _, name := range mat.TRCs {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		trc, err := cppki.DecodeSignedTRC(raw)
		require.NoError(t, err)
		w.insertTRCs(trc)
	}
	for iaStr, keys := range mat.Keys {
		ia := addr.MustParseIA(iaStr)
		for _, k := range keys {
			chain, err := cppki.ReadPEMCerts(filepath.Join(dir, k.Chain))
			require.NoError(t, err)
			raw, err := os.ReadFile(filepath.Join(dir, k.Key))
			require.NoError(t, err)
			block, _ := pem.Decode(raw)
			require.NotNil(t, block)
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			require.NoError(t, err)
			w.addChain(ia, pkitest.Cert{Cert: chain[0], Key: key.(crypto.Signer)}, chain)
		}
	}
	return w
}

// TestPQCompatFinal reads the segment that went through the old code
// (seg_ab.pb: A new, B old), extends it with C (new) and verifies it fully.
func TestPQCompatFinal(t *testing.T) {
	dir := compatDir(t)
	if _, err := os.Stat(filepath.Join(dir, "seg_ab.pb")); err != nil {
		t.Skip("seg_ab.pb not present; run the old side first")
	}
	ctx := context.Background()
	w := loadCompatWorld(t, dir)
	orig := readSegment(t, dir, "seg_a.pb")
	pseg := readSegment(t, dir, "seg_ab.pb")
	require.Len(t, pseg.ASEntries, 2)

	// A's entry is byte-identical, additional signatures included.
	assert.True(t, proto.Equal(orig.ASEntries[0].Signed, pseg.ASEntries[0].Signed))
	origRaw, err := proto.Marshal(orig.ASEntries[0].Signed)
	require.NoError(t, err)
	gotRaw, err := proto.Marshal(pseg.ASEntries[0].Signed)
	require.NoError(t, err)
	assert.Equal(t, origRaw, gotRaw)

	// B is a legacy entry.
	assert.Empty(t, pseg.ASEntries[1].Signed.AdditionalSignatures)
	assert.Nil(t, pseg.ASEntries[1].Extensions.SignatureManifest)

	w.extendNew(pseg, asEntry(iaC, 0, 4, 0), mldsa65)
	pseg = roundTrip(t, pseg)
	writeSegment(t, dir, "seg_abc.pb", pseg)

	for _, e := range []int{0, 2} {
		assert.Equal(t, []asn1.ObjectIdentifier{es384, mldsa65},
			pseg.ASEntries[e].Extensions.SignatureManifest.Algorithms, "entry %d", e)
		require.Len(t, pseg.ASEntries[e].Signed.AdditionalSignatures, 1)
	}
	require.NoError(t, verifyAll(ctx, pseg, w.verifier()), "full verifier")
	require.NoError(t, verifyAll(ctx, pseg, w.verifier(es384)), "ECDSA-only verifier")
	// Legacy verification of every primary.
	for i, e := range pseg.ASEntries {
		v := w.verifier()
		v.BoundIA = e.Local
		require.NoError(t, pseg.VerifyASEntry(ctx, v, i), "entry %d", i)
	}
	// Policy check per entry: A and C satisfy all suites with a valid ML-DSA
	// signature; B satisfies the ECDSA-only suite of stage 1.
	for i, e := range pseg.ASEntries {
		v := w.verifier()
		v.BoundIA = e.Local
		require.NoError(t, pseg.VerifyASEntryMulti(ctx, v, i), "entry %d", i)
	}
}

// TestPQCompatNotifyTRC covers the new side of part C:
//
//  3. a new verifier with TRC N and N+1 accepts a primary whose key ID
//     references TRC N;
//  4. as 3, but TRC N's roots removed from N+1: rejected once TRC N is no
//     longer in its grace period (dependency on the freeze).
func TestPQCompatNotifyTRC(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	type result struct {
		Case     string `json:"case"`
		Accepted bool   `json:"accepted"`
		Err      string `json:"err,omitempty"`
		Fetches  int64  `json:"trc_fetches"`
	}
	var results []result
	run := func(name string, opts pkitest.MigrationOptions, wantOK bool) {
		t.Run(name, func(t *testing.T) {
			m := pkitest.NewMigration(t, opts)
			w := newWorld(t)
			w.insertTRCs(m.TRCN, m.TRCN1)
			ca := m.CA
			if opts.DropNRoots {
				// A CA under TRC N's root, which N+1 no longer contains.
				ca = pkitest.CA(t, es384, m.Opts.Core, "ca-under-n", m.Root,
					m.Opts.CertValidity)
			}
			as, chain := m.IssueASFrom(t, iaA, es384, ca)
			w.addChain(iaA, as, chain)
			// Built by hand: SignerGen itself refuses a chain that no active
			// TRC accepts (case 4b).
			signer := trust.Signer{
				PrivateKey:   as.Key,
				Algorithm:    signed.ECDSAWithSHA384,
				AlgorithmOID: es384,
				IA:           iaA,
				Subject:      as.Cert.Subject,
				Chain:        chain,
				SubjectKeyID: as.Cert.SubjectKeyId,
				Expiration:   as.Cert.NotAfter,
				TRCID:        m.TRCN.TRC.ID, // pinned to TRC N
				ChainValidity: cppki.Validity{
					NotBefore: as.Cert.NotBefore,
					NotAfter:  as.Cert.NotAfter,
				},
			}
			pseg := newSeg(t)
			require.NoError(t, pseg.AddASEntry(ctx, asEntry(iaA, iaB, 0, 1), signer))
			pseg = roundTrip(t, pseg)
			v := w.verifier()
			v.BoundIA = iaA
			err := pseg.VerifyASEntry(ctx, v, 0)
			r := result{Case: name, Accepted: err == nil,
				Fetches: w.fetcher.trcCalls.Load()}
			if err != nil {
				r.Err = err.Error()
			}
			results = append(results, r)
			if wantOK {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
	run("3: key ID -> N, verifier has N and N+1", pkitest.MigrationOptions{}, true)
	run("4a: N's roots dropped from N+1, N in grace", pkitest.MigrationOptions{
		DropNRoots:   true,
		NextValidity: pkitest.Validity(now.Add(-time.Hour), 365*24*time.Hour),
		GracePeriod:  24 * time.Hour,
	}, true)
	run("4b: N's roots dropped from N+1, grace over", pkitest.MigrationOptions{
		DropNRoots:   true,
		NextValidity: pkitest.Validity(now.Add(-24*time.Hour), 365*24*time.Hour),
		GracePeriod:  time.Hour,
	}, false)
	if dir := os.Getenv("PQCOMPAT_DIR"); dir != "" {
		raw, err := json.MarshalIndent(results, "", "  ")
		require.NoError(t, err)
		writeFile(t, dir, "results_c_new.json", raw)
	}
}

// TestPQCompatSizes measures encoded PCB sizes with 3, 5 and 8 AS entries,
// without and with additional ML-DSA signatures. Entries carry no peer
// entries and no other extensions.
func TestPQCompatSizes(t *testing.T) {
	type row struct {
		Variant string `json:"variant"`
		Entries int    `json:"entries"`
		Bytes   int    `json:"bytes"`
	}
	variants := []struct {
		name string
		pq   asn1.ObjectIdentifier // nil: no additional signature
	}{
		{"ECDSA P-384 only", nil},
		{"ECDSA P-384 + ML-DSA-44", sigalg.MLDSA44},
		{"ECDSA P-384 + ML-DSA-65", mldsa65},
		{"ECDSA P-384 + ML-DSA-87", sigalg.MLDSA87},
	}
	var rows []row
	for _, v := range variants {
		// The TRC N+1 policy lists the variant's ML-DSA parameter set as
		// optional; the signer selection only adds allowed algorithms.
		opts := pkitest.MigrationOptions{}
		if v.pq != nil {
			opts.PQ = v.pq
		}
		m := pkitest.NewMigration(t, opts)
		w := newWorld(t)
		w.insertTRCs(m.TRCN, m.TRCN1)
		var ias []addr.IA
		for i := range 8 {
			ia := addr.MustIAFrom(1, addr.AS(0xff00_0000_0110+uint64(i)))
			ias = append(ias, ia)
			w.addAS(m, ia, es384)
			if v.pq != nil {
				w.addAS(m, ia, v.pq)
			}
		}
		var extra []asn1.ObjectIdentifier
		if v.pq != nil {
			extra = []asn1.ObjectIdentifier{v.pq}
		}
		for _, n := range []int{3, 5, 8} {
			pseg := newSeg(t)
			for i := range n {
				next := addr.IA(0)
				eg := uint16(0)
				if i < n-1 {
					next, eg = ias[i+1], uint16(2*i+1)
				}
				w.extendNew(pseg, asEntry(ias[i], next, uint16(2*i), eg), extra...)
			}
			for _, e := range pseg.ASEntries {
				require.Len(t, e.Signed.AdditionalSignatures, len(extra))
			}
			raw, err := proto.Marshal(seg.PathSegmentToPB(pseg))
			require.NoError(t, err)
			rows = append(rows, row{Variant: v.name, Entries: n, Bytes: len(raw)})
			t.Logf("%-36s %d entries: %6d bytes", v.name, n, len(raw))
		}
	}
	if dir := os.Getenv("PQCOMPAT_DIR"); dir != "" {
		raw, err := json.MarshalIndent(rows, "", "  ")
		require.NoError(t, err)
		writeFile(t, dir, "sizes.json", raw)
	}
}
