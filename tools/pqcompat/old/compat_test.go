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

// Package pqcompat is the old side of the compatibility harness. It is
// copied into an unmodified checkout (draft-15 code) by tools/pqcompat/run.sh
// and only uses that checkout's APIs. It must not be built in the new tree.
package pqcompat

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/control/beacon"
	bcconnect "github.com/scionproto/scion/control/beaconing/connect"
	bcgrpc "github.com/scionproto/scion/control/beaconing/grpc"
	segreggrpc "github.com/scionproto/scion/control/segreg/grpc"
	"github.com/scionproto/scion/control/segreq"
	segreqconnect "github.com/scionproto/scion/control/segreq/connect"
	segreqgrpc "github.com/scionproto/scion/control/segreq/grpc"
	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/proto/control_plane/v1/control_planeconnect"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/slayers/path/scion"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/private/pathdb/query"
	"github.com/scionproto/scion/private/segment/seghandler"
	"github.com/scionproto/scion/private/segment/segverifier"
	beaconsqlite "github.com/scionproto/scion/private/storage/beacon/sqlite"
	"github.com/scionproto/scion/private/storage/db"
	pathsqlite "github.com/scionproto/scion/private/storage/path/sqlite"
	trustsqlite "github.com/scionproto/scion/private/storage/trust/sqlite"
	"github.com/scionproto/scion/private/trust"
	"github.com/scionproto/scion/private/trust/compat"
)

var (
	iaA = addr.MustParseIA("1-ff00:0:110")
	iaB = addr.MustParseIA("1-ff00:0:111")
	iaC = addr.MustParseIA("1-ff00:0:112")
)

type material struct {
	TRCs []string                 `json:"trcs"`
	Keys map[string][]materialKey `json:"keys"`
}

type materialKey struct {
	Algorithm string `json:"algorithm"`
	Chain     string `json:"chain"`
	Key       string `json:"key"`
}

// countingFetcher serves TRCs as a real fetcher would: it decodes the raw
// TRC with this checkout's cppki and counts fetch attempts.
type countingFetcher struct {
	raw       map[cppki.TRCID][]byte
	trcCalls  atomic.Int64
	decodeErr atomic.Value
}

func (f *countingFetcher) Chains(context.Context, trust.ChainQuery,
	net.Addr) ([][]*x509.Certificate, error) {
	return nil, serrors.New("no chains")
}

func (f *countingFetcher) TRC(_ context.Context, id cppki.TRCID,
	_ net.Addr) (cppki.SignedTRC, error) {

	f.trcCalls.Add(1)
	raw, ok := f.raw[id]
	if !ok {
		return cppki.SignedTRC{}, serrors.New("TRC not found", "id", id)
	}
	trc, err := cppki.DecodeSignedTRC(raw)
	if err != nil {
		f.decodeErr.Store(err.Error())
		return cppki.SignedTRC{}, serrors.Wrap("decoding fetched TRC", err)
	}
	return trc, nil
}

type allowAll struct{}

func (allowAll) AllowRecursion(net.Addr) error { return nil }

type fixedRouter struct{}

func (fixedRouter) ChooseServer(context.Context, addr.ISD) (net.Addr, error) {
	return &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 1}, nil
}

type staticRing []crypto.Signer

func (r staticRing) PrivateKeys(context.Context) ([]crypto.Signer, error) { return r, nil }

type world struct {
	t       *testing.T
	dir     string
	db      trust.DB
	fetcher *countingFetcher
	keys    map[addr.IA]staticRing
}

func dir(t *testing.T) string {
	d := os.Getenv("PQCOMPAT_DIR")
	if d == "" {
		t.Skip("PQCOMPAT_DIR not set")
	}
	return d
}

var dbCounter atomic.Int64

// newWorld loads TRC N only, the ECDSA chains and keys. ML-DSA material is
// skipped: an old AS never has it.
func newWorld(t *testing.T) *world {
	d := dir(t)
	raw, err := os.ReadFile(filepath.Join(d, "material.json"))
	require.NoError(t, err)
	var mat material
	require.NoError(t, json.Unmarshal(raw, &mat))

	tdb, err := trustsqlite.New(fmt.Sprintf("old_%d",
		dbCounter.Add(1)), &db.SqliteConfig{InMemory: true})
	require.NoError(t, err)
	w := &world{t: t, dir: d, db: tdb, keys: map[addr.IA]staticRing{},
		fetcher: &countingFetcher{raw: map[cppki.TRCID][]byte{}}}

	trcN := w.readTRC("trc_n.der")
	_, err = tdb.InsertTRC(context.Background(), trcN)
	require.NoError(t, err)
	rawN1, err := os.ReadFile(filepath.Join(d, "trc_n1.der"))
	require.NoError(t, err)
	n1ID := trcN.TRC.ID
	n1ID.Serial++
	w.fetcher.raw[n1ID] = rawN1

	for iaStr, keys := range mat.Keys {
		ia := addr.MustParseIA(iaStr)
		for _, k := range keys {
			if k.Algorithm != "ecdsa-with-SHA384" {
				continue
			}
			chain, err := cppki.ReadPEMCerts(filepath.Join(d, k.Chain))
			require.NoError(t, err)
			_, err = tdb.InsertChain(context.Background(), chain)
			require.NoError(t, err)
			raw, err := os.ReadFile(filepath.Join(d, k.Key))
			require.NoError(t, err)
			block, _ := pem.Decode(raw)
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			require.NoError(t, err)
			w.keys[ia] = append(w.keys[ia], key.(crypto.Signer))
		}
	}
	return w
}

func (w *world) readTRC(name string) cppki.SignedTRC {
	raw, err := os.ReadFile(filepath.Join(w.dir, name))
	require.NoError(w.t, err)
	trc, err := cppki.DecodeSignedTRC(raw)
	require.NoError(w.t, err)
	return trc
}

func (w *world) verifier() compat.Verifier {
	return compat.Verifier{Verifier: trust.Verifier{Engine: trust.FetchingProvider{
		DB: w.db, Fetcher: w.fetcher, Recurser: allowAll{}, Router: fixedRouter{},
	}}}
}

func (w *world) signer(ia addr.IA) trust.Signer {
	gen := trust.SignerGen{IA: ia, DB: w.db, KeyRing: w.keys[ia]}
	s, err := gen.Generate(context.Background())
	require.NoError(w.t, err)
	require.NotEmpty(w.t, s)
	signer, err := trust.LastExpiring(s, cppki.Validity{
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now()})
	require.NoError(w.t, err)
	return signer
}

func (w *world) readSegmentPB(name string) (*cppb.PathSegment, []byte) {
	raw, err := os.ReadFile(filepath.Join(w.dir, name))
	require.NoError(w.t, err)
	var pb cppb.PathSegment
	require.NoError(w.t, proto.Unmarshal(raw, &pb))
	return &pb, raw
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

// result is one row of table B.
type result struct {
	Path     string `json:"path"`
	Status   string `json:"status"` // preserved / dropped / n.a. / error
	Evidence string `json:"evidence"`
}

// entrySignedBytes returns the deterministic encoding of the SignedMessage
// of A's entry, unknown fields included.
func entrySignedBytes(t *testing.T, s *seg.PathSegment) []byte {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(s.ASEntries[0].Signed)
	require.NoError(t, err)
	return raw
}

func compare(t *testing.T, name string, want []byte, got *seg.PathSegment,
	res *[]result) {

	t.Helper()
	g := entrySignedBytes(t, got)
	unknown := len(got.ASEntries[0].Signed.ProtoReflect().GetUnknown())
	status := "preserved"
	if !bytes.Equal(want, g) {
		status = "dropped"
	}
	*res = append(*res, result{Path: name, Status: status, Evidence: fmt.Sprintf(
		"A's SignedMessage %d bytes (want %d), byte-identical=%v, unknown fields=%d bytes",
		len(g), len(want), bytes.Equal(want, g), unknown)})
	assert.Equal(t, want, g, name)
}

// replyPeer is the peer address the beaconing and registration servers
// expect: a SCION UDP address with a reply path whose current hop field
// carries the ingress interface.
func replyPeer(t *testing.T, ia addr.IA, ingress uint16) *peer.Peer {
	t.Helper()
	dec := scion.Decoded{
		Base: scion.Base{
			PathMeta: scion.MetaHdr{SegLen: [3]uint8{1, 0, 0}},
			NumINF:   1,
			NumHops:  1,
		},
		InfoFields: []path.InfoField{{ConsDir: true, SegID: 1, Timestamp: 1}},
		HopFields:  []path.HopField{{ConsIngress: ingress, ExpTime: 63}},
	}
	raw := make([]byte, dec.Len())
	require.NoError(t, dec.SerializeTo(raw))
	var rp scion.Raw
	require.NoError(t, rp.DecodeFromBytes(raw))
	return &peer.Peer{Addr: &snet.UDPAddr{
		IA:      ia,
		Path:    snet.RawReplyPath{Path: &rp},
		NextHop: &net.UDPAddr{IP: net.IP{127, 0, 0, 1}, Port: 30041},
		Host:    &net.UDPAddr{IP: net.IP{127, 0, 0, 2}, Port: 30252},
	}}
}

type captureHandler struct {
	got chan beacon.Beacon
}

func (h captureHandler) HandleBeacon(_ context.Context, b beacon.Beacon,
	_ *snet.UDPAddr) error {

	h.got <- b
	return nil
}

// TestOldSideB runs the segment from the new side through the old code
// paths and writes seg_ab.pb (A new, B old) and results_b_old.json.
func TestOldSideB(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	var res []result

	// 1. Decode.
	pbA, rawA := w.readSegmentPB("seg_a.pb")
	unknown := len(pbA.AsEntries[0].Signed.ProtoReflect().GetUnknown())
	require.NotZero(t, unknown, "field 3 must be an unknown field here")
	res = append(res, result{Path: "proto.Unmarshal (PathSegment)", Status: "preserved",
		Evidence: fmt.Sprintf("segment %d bytes; field 3 kept as %d unknown bytes",
			len(rawA), unknown)})
	pseg, err := seg.BeaconFromPB(pbA)
	require.NoError(t, err)
	want := entrySignedBytes(t, pseg)
	compare(t, "seg.BeaconFromPB", want, pseg, &res)

	// 2. Verification with the old verifier (TRC N only).
	err = segverifier.VerifySegment(ctx, w.verifier(), nil, pseg)
	require.NoError(t, err)
	res = append(res, result{Path: "segverifier.VerifySegment", Status: "n.a.",
		Evidence: fmt.Sprintf("accepted; TRC fetch attempts=%d", w.fetcher.trcCalls.Load())})

	// 3. Extension with the old signer (what DefaultExtender calls).
	require.NoError(t, pseg.AddASEntry(ctx, asEntry(iaB, iaC, 2, 3), w.signer(iaB)))
	compare(t, "seg.AddASEntry (old signer)", want, pseg, &res)
	err = segverifier.VerifySegment(ctx, w.verifier(), nil, pseg)
	require.NoError(t, err)

	// 4. PathSegmentToPB and wire round trip.
	raw, err := proto.Marshal(seg.PathSegmentToPB(pseg))
	require.NoError(t, err)
	var pb cppb.PathSegment
	require.NoError(t, proto.Unmarshal(raw, &pb))
	rt, err := seg.BeaconFromPB(&pb)
	require.NoError(t, err)
	compare(t, "seg.PathSegmentToPB + proto.Marshal", want, rt, &res)

	// 5. Beacon DB (sqlite file).
	bdb, err := beaconsqlite.New(filepath.Join(t.TempDir(), "beacon.db"), iaB,
		&db.SqliteConfig{})
	require.NoError(t, err)
	defer bdb.Close()
	_, err = bdb.InsertBeacon(ctx, beacon.Beacon{Segment: pseg, InIfID: 2}, beacon.UsageProp)
	require.NoError(t, err)
	cands, err := bdb.CandidateBeacons(ctx, 10, beacon.UsageProp, 0)
	require.NoError(t, err)
	require.Len(t, cands, 1)
	compare(t, "beacon DB sqlite InsertBeacon/CandidateBeacons", want, cands[0].Segment, &res)
	fromDB := cands[0].Segment

	// 6. gRPC (bufconn) through SegmentCreationServer.
	got := make(chan beacon.Beacon, 2)
	h := captureHandler{got: got}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any,
		_ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(peer.NewContext(ctx, replyPeer(t, iaB, 2)), req)
	}))
	cppb.RegisterSegmentCreationServiceServer(srv, bcgrpc.SegmentCreationServer{Handler: h})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) {
			return lis.Dial()
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	_, err = cppb.NewSegmentCreationServiceClient(conn).Beacon(ctx,
		&cppb.BeaconRequest{Segment: seg.PathSegmentToPB(fromDB)})
	require.NoError(t, err)
	viaGRPC := (<-got).Segment
	compare(t, "gRPC Beacon (bufconn, SegmentCreationServer)", want, viaGRPC, &res)

	// 7. connect (httptest) through the connect SegmentCreationServer.
	_, handler := control_planeconnect.NewSegmentCreationServiceHandler(
		bcconnect.SegmentCreationServer{
			SegmentCreationServer: &bcgrpc.SegmentCreationServer{Handler: h},
		})
	hs := httptest.NewServer(withPeer(t, iaB, handler))
	defer hs.Close()
	_, err = control_planeconnect.NewSegmentCreationServiceClient(hs.Client(), hs.URL).
		Beacon(ctx, connect.NewRequest(&cppb.BeaconRequest{
			Segment: seg.PathSegmentToPB(viaGRPC),
		}))
	require.NoError(t, err)
	viaConnect := (<-got).Segment
	compare(t, "connect Beacon (httptest, SegmentCreationServer)", want, viaConnect, &res)

	raw, err = proto.Marshal(seg.PathSegmentToPB(viaConnect))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(w.dir, "seg_ab.pb"), raw, 0o644))

	// 8. Registration and lookup. B terminates the segment and registers it
	// as a down segment at the core AS A.
	pbA2, _ := w.readSegmentPB("seg_a.pb")
	term, err := seg.BeaconFromPB(pbA2)
	require.NoError(t, err)
	require.NoError(t, term.AddASEntry(ctx, asEntry(iaB, 0, 2, 0), w.signer(iaB)))
	pathDB, err := pathsqlite.New(filepath.Join(t.TempDir(), "path.db"), &db.SqliteConfig{})
	require.NoError(t, err)
	defer pathDB.Close()
	reg := &segreggrpc.RegistrationServer{
		LocalIA: iaA,
		SegHandler: seghandler.Handler{
			Verifier: &seghandler.DefaultVerifier{Verifier: w.verifier()},
			Storage:  &seghandler.DefaultStorage{PathDB: pathDB},
		},
	}
	_, err = reg.SegmentsRegistration(peer.NewContext(ctx, replyPeer(t, iaB, 1)),
		&cppb.SegmentsRegistrationRequest{
			Segments: map[int32]*cppb.SegmentsRegistrationRequest_Segments{
				int32(seg.TypeDown): {Segments: []*cppb.PathSegment{
					seg.PathSegmentToPB(term),
				}},
			},
		})
	require.NoError(t, err)
	stored, err := pathDB.Get(ctx, &query.Params{})
	require.NoError(t, err)
	require.Len(t, stored, 1)
	compare(t, "segment registration handler + path DB sqlite", want, stored[0].Seg, &res)

	lookup := &segreqgrpc.LookupServer{Lookuper: segreq.AuthoritativeLookup{
		LocalIA:     iaA,
		CoreChecker: segreq.CoreChecker{Inspector: trust.DBInspector{DB: w.db}},
		PathDB:      pathDB,
	}}
	rep, err := lookup.Segments(ctx, &cppb.SegmentsRequest{
		SrcIsdAs: uint64(iaA), DstIsdAs: uint64(iaB),
	})
	require.NoError(t, err)
	down := rep.Segments[int32(seg.TypeDown)].GetSegments()
	require.Len(t, down, 1)
	looked, err := seg.SegmentFromPB(down[0])
	require.NoError(t, err)
	compare(t, "segment lookup handler (gRPC server, path DB)", want, looked, &res)

	_, lh := control_planeconnect.NewSegmentLookupServiceHandler(
		segreqconnect.LookupServer{LookupServer: lookup})
	ls := httptest.NewServer(lh)
	defer ls.Close()
	crep, err := control_planeconnect.NewSegmentLookupServiceClient(ls.Client(), ls.URL).
		Segments(ctx, connect.NewRequest(&cppb.SegmentsRequest{
			SrcIsdAs: uint64(iaA), DstIsdAs: uint64(iaB),
		}))
	require.NoError(t, err)
	cdown := crep.Msg.Segments[int32(seg.TypeDown)].GetSegments()
	require.Len(t, cdown, 1)
	clooked, err := seg.SegmentFromPB(cdown[0])
	require.NoError(t, err)
	compare(t, "segment lookup (connect, httptest)", want, clooked, &res)
	require.NoError(t, segverifier.VerifySegment(ctx, w.verifier(), nil, clooked))

	out, err := json.MarshalIndent(res, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(w.dir, "results_b_old.json"), out, 0o644))
}

func withPeer(t *testing.T, ia addr.IA, h http.Handler) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(rw, r.WithContext(peer.NewContext(r.Context(), replyPeer(t, ia, 2))))
	})
}

// TestOldSideC covers the old-verifier cases of part C.
func TestOldSideC(t *testing.T) {
	ctx := context.Background()
	type cres struct {
		Case     string   `json:"case"`
		Accepted bool     `json:"accepted"`
		Errors   []string `json:"errors,omitempty"`
		Fetches  []int64  `json:"trc_fetches_after_each_attempt"`
		Note     string   `json:"note,omitempty"`
	}
	var out []cres

	// Case 1: pinned primary (key ID -> N), additional -> N+1.
	{
		w := newWorld(t)
		pb, _ := w.readSegmentPB("seg_a.pb")
		pseg, err := seg.BeaconFromPB(pb)
		require.NoError(t, err)
		r := cres{Case: "1: pinned primary (key ID -> N)", Accepted: true}
		for range 3 {
			if err := segverifier.VerifySegment(ctx, w.verifier(), nil, pseg); err != nil {
				r.Accepted = false
				r.Errors = append(r.Errors, err.Error())
			}
			r.Fetches = append(r.Fetches, w.fetcher.trcCalls.Load())
		}
		assert.True(t, r.Accepted)
		assert.Zero(t, w.fetcher.trcCalls.Load())
		out = append(out, r)
	}
	// Case 2: unpinned primary (key ID -> N+1).
	{
		w := newWorld(t)
		pb, _ := w.readSegmentPB("seg_unpinned.pb")
		pseg, err := seg.BeaconFromPB(pb)
		require.NoError(t, err)
		r := cres{Case: "2: unpinned primary (key ID -> N+1)", Accepted: true}
		for range 3 {
			if err := segverifier.VerifySegment(ctx, w.verifier(), nil, pseg); err != nil {
				r.Accepted = false
				r.Errors = append(r.Errors, err.Error())
			}
			r.Fetches = append(r.Fetches, w.fetcher.trcCalls.Load())
		}
		if v := w.fetcher.decodeErr.Load(); v != nil {
			r.Note = "fetched TRC N+1 failed to decode: " + v.(string)
		}
		assert.False(t, r.Accepted)
		out = append(out, r)
	}
	// Case 5: TRC N+1 handed to the old code directly.
	{
		w := newWorld(t)
		raw, err := os.ReadFile(filepath.Join(w.dir, "trc_n1.der"))
		require.NoError(t, err)
		r := cres{Case: "5: old code receives TRC N+1 directly"}
		n1, err := cppki.DecodeSignedTRC(raw)
		if err != nil {
			r.Errors = append(r.Errors, "DecodeSignedTRC: "+err.Error())
		} else {
			trcN := w.readTRC("trc_n.der")
			if err := n1.Verify(&trcN.TRC); err != nil {
				r.Errors = append(r.Errors, "SignedTRC.Verify: "+err.Error())
			} else {
				r.Accepted = true
			}
		}
		latest, err := w.db.SignedTRC(ctx, cppki.TRCID{ISD: 1,
			Base: scrypto.LatestVer, Serial: scrypto.LatestVer})
		require.NoError(t, err)
		pb, _ := w.readSegmentPB("seg_a.pb")
		pseg, err := seg.BeaconFromPB(pb)
		require.NoError(t, err)
		verr := segverifier.VerifySegment(ctx, w.verifier(), nil, pseg)
		r.Note = fmt.Sprintf("latest TRC in DB afterwards: %s; pinned segment still "+
			"verifies: %v", latest.TRC.ID, verr == nil)
		assert.False(t, r.Accepted)
		assert.NoError(t, verr)
		out = append(out, r)
	}
	// Case 5b: TRC N+1 with fields [2]/[3] but only ECDSA certificates.
	{
		w := newWorld(t)
		raw, err := os.ReadFile(filepath.Join(w.dir, "trc_n1_ecdsa_only.der"))
		require.NoError(t, err)
		r := cres{Case: "5b: old code receives an ECDSA-only TRC N+1 with field [2]"}
		n1, err := cppki.DecodeSignedTRC(raw)
		if err != nil {
			r.Errors = append(r.Errors, "DecodeSignedTRC: "+err.Error())
		} else {
			trcN := w.readTRC("trc_n.der")
			if err := n1.Verify(&trcN.TRC); err != nil {
				r.Errors = append(r.Errors, "SignedTRC.Verify: "+err.Error())
			} else {
				r.Accepted = true
				r.Note = "decoded and verified; the policy field is ignored"
			}
		}
		out = append(out, r)
	}
	// Case 5b, continued: since TRC N is the newest ECDSA-only TRC, signers
	// pin their key IDs to this TRC. The old verifier knows only TRC N,
	// fetches the ECDSA-only TRC through NotifyTRC and verifies the entry.
	{
		w := newWorld(t)
		raw, err := os.ReadFile(filepath.Join(w.dir, "trc_n1_ecdsa_only.der"))
		require.NoError(t, err)
		n1ID := cppki.TRCID{ISD: 1, Base: 1, Serial: 2}
		w.fetcher.raw[n1ID] = raw
		chain, err := cppki.ReadPEMCerts(filepath.Join(w.dir, "chain_ecdsa_only_update.pem"))
		require.NoError(t, err)
		_, err = w.db.InsertChain(ctx, chain)
		require.NoError(t, err)
		pb, _ := w.readSegmentPB("seg_pin_ecdsa_only.pb")
		pseg, err := seg.BeaconFromPB(pb)
		require.NoError(t, err)
		r := cres{Case: "5b: key ID pinned to the ECDSA-only TRC with field [2]",
			Accepted: true}
		for range 3 {
			if err := segverifier.VerifySegment(ctx, w.verifier(), nil, pseg); err != nil {
				r.Accepted = false
				r.Errors = append(r.Errors, err.Error())
			}
			r.Fetches = append(r.Fetches, w.fetcher.trcCalls.Load())
		}
		assert.True(t, r.Accepted)
		out = append(out, r)
	}
	raw, err := json.MarshalIndent(out, "", "  ")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir(t), "results_c_old.json"), raw, 0o644))
}
