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

package grpc_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/private/segment/segfetcher"
	segfetchergrpc "github.com/scionproto/scion/private/segment/segfetcher/grpc"
)

type lookupServer struct {
	cppb.UnimplementedSegmentLookupServiceServer
	rep *cppb.SegmentsResponse
}

func (s lookupServer) Segments(context.Context,
	*cppb.SegmentsRequest) (*cppb.SegmentsResponse, error) {
	return s.rep, nil
}

type bufDialer struct{ l *bufconn.Listener }

func (d bufDialer) Dial(ctx context.Context, _ net.Addr) (*grpc.ClientConn, error) {
	return grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return d.l.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
}

type ecSigner struct{ key *ecdsa.PrivateKey }

func (s ecSigner) Sign(_ context.Context, msg []byte,
	ad ...[]byte) (*cryptopb.SignedMessage, error) {

	hdr := signed.Header{
		SignatureAlgorithm: signed.ECDSAWithSHA256,
		VerificationKeyID:  []byte("key"),
		Timestamp:          time.Now(),
	}
	for _, d := range ad {
		hdr.AssociatedDataLength += len(d)
	}
	return signed.Sign(hdr, msg, s.key, ad...)
}

// TestRequesterLargeResponse checks that segment lookups accept responses
// above gRPC's default 4 MiB receive limit, as they occur with post-quantum
// additional signatures.
func TestRequesterLargeResponse(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ps, err := seg.CreateSegment(time.Now(), 1)
	require.NoError(t, err)
	require.NoError(t, ps.AddASEntry(context.Background(), seg.ASEntry{
		Local: addr.MustParseIA("1-ff00:0:110"),
		MTU:   1500,
		HopEntry: seg.HopEntry{HopField: seg.HopField{ExpTime: 63,
			MAC: [path.MacLen]byte{1, 2, 3, 4, 5, 6}}},
	}, ecSigner{key: key}))
	// Add a dummy additional signature of the size of an ML-DSA-65 one.
	pb := seg.PathSegmentToPB(ps)
	pb.AsEntries[0].Signed.AdditionalSignatures = []*cryptopb.AdditionalSignature{{
		HeaderAndBody: make([]byte, 100), Signature: make([]byte, 3309)}}
	size := proto.Size(pb)
	n := (5<<20)/size + 1
	segs := make([]*cppb.PathSegment, n)
	for i := range segs {
		segs[i] = pb
	}
	rep := &cppb.SegmentsResponse{Segments: map[int32]*cppb.SegmentsResponse_Segments{
		int32(seg.TypeCore): {Segments: segs}}}
	require.Greater(t, proto.Size(rep), 4<<20)

	l := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	cppb.RegisterSegmentLookupServiceServer(srv, lookupServer{rep: rep})
	go func() { _ = srv.Serve(l) }()
	defer srv.Stop()

	t.Run("default limit rejects the response", func(t *testing.T) {
		conn, err := bufDialer{l: l}.Dial(context.Background(), nil)
		require.NoError(t, err)
		defer conn.Close()
		_, err = cppb.NewSegmentLookupServiceClient(conn).Segments(context.Background(),
			&cppb.SegmentsRequest{})
		assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	})
	t.Run("requester accepts it", func(t *testing.T) {
		r := segfetchergrpc.Requester{Dialer: bufDialer{l: l}}
		reply, err := r.Segments(context.Background(), segfetcher.Request{}, nil)
		require.NoError(t, err)
		assert.Len(t, reply.Segments, n)
	})
}
