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
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/xtest"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/cppki/pkitest"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	"github.com/scionproto/scion/private/storage/db"
	"github.com/scionproto/scion/private/storage/trust/sqlite"
	"github.com/scionproto/scion/private/trust"
)

type staticRing []crypto.Signer

func (r staticRing) PrivateKeys(context.Context) ([]crypto.Signer, error) { return r, nil }

// TestSignerGenKeyIDPin checks the key ID rule: signers reference TRC N, the
// newest TRC whose certificates all use ECDSA, while it has not expired, and
// the latest TRC otherwise.
func TestSignerGenKeyIDPin(t *testing.T) {
	now := time.Now()
	ia := addr.MustParseIA("1-ff00:0:110")

	type tc struct {
		opts  pkitest.MigrationOptions
		trcs  func(m *pkitest.Migration) []cppki.SignedTRC
		keyID cppki.TRCID
		// onlyECDSA is whether the key ID TRC can be verified by draft-15
		// relying parties, i.e., whether the primary is legacy.
		onlyECDSA bool
	}
	testCases := map[string]tc{
		"before TRC N+1 exists": {
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN}
			},
			keyID:     cppki.TRCID{ISD: 1, Base: 1, Serial: 1},
			onlyECDSA: true,
		},
		"after TRC N+1, TRC N valid": {
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN, m.TRCN1}
			},
			keyID:     cppki.TRCID{ISD: 1, Base: 1, Serial: 1},
			onlyECDSA: true,
		},
		"after TRC N+2, TRC N valid": {
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN, m.TRCN1, m.TRCN2}
			},
			keyID:     cppki.TRCID{ISD: 1, Base: 1, Serial: 1},
			onlyECDSA: true,
		},
		"after TRC N expired": {
			opts: pkitest.MigrationOptions{
				TRCNValidity: pkitest.Validity(now.Add(-48*time.Hour), 47*time.Hour),
				NextValidity: pkitest.Validity(now.Add(-24*time.Hour), 365*24*time.Hour),
			},
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN, m.TRCN1, m.TRCN2}
			},
			keyID: cppki.TRCID{ISD: 1, Base: 1, Serial: 3},
		},
		"TRC N missing from the store": {
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN1, m.TRCN2}
			},
			keyID: cppki.TRCID{ISD: 1, Base: 1, Serial: 3},
		},
		"ISD never adopts the field": {
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN, m.LegacyUpdate}
			},
			keyID:     cppki.TRCID{ISD: 1, Base: 1, Serial: 2},
			onlyECDSA: true,
		},
		// The new fields alone do not end the pin: TRC N+1 with
		// signatureAlgorithms but only ECDSA certificates is verifiable by
		// draft-15 relying parties (report case 5b), so it becomes TRC N.
		"ECDSA-only TRC with signatureAlgorithms": {
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN, m.ECDSAOnlyUpdate}
			},
			keyID:     cppki.TRCID{ISD: 1, Base: 1, Serial: 2},
			onlyECDSA: true,
		},
		// TRC N is the newest ECDSA-only TRC, not the newest TRC without
		// signatureAlgorithms (which would be serial 1).
		"ECDSA-only TRC with signatureAlgorithms, then ML-DSA TRC": {
			trcs: func(m *pkitest.Migration) []cppki.SignedTRC {
				return []cppki.SignedTRC{m.TRCN, m.ECDSAOnlyUpdate, m.TRCN2}
			},
			keyID:     cppki.TRCID{ISD: 1, Base: 1, Serial: 2},
			onlyECDSA: true,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			m := pkitest.NewMigration(t, tc.opts)
			tdb, err := sqlite.New(xtest.SanitizedName(t), &db.SqliteConfig{InMemory: true})
			require.NoError(t, err)
			ctx := context.Background()
			for _, trc := range tc.trcs(m) {
				_, err := tdb.InsertTRC(ctx, trc)
				require.NoError(t, err)
			}
			ecAS, ecChain := m.IssueAS(t, ia, sigalg.ECDSAWithSHA384)
			_, err = tdb.InsertChain(ctx, ecChain)
			require.NoError(t, err)
			keys := staticRing{ecAS.Key}
			latest := tc.trcs(m)[len(tc.trcs(m))-1]
			if !latest.TRC.OnlyECDSA() {
				pqAS, pqChain := m.IssueAS(t, ia, sigalg.MLDSA65)
				_, err = tdb.InsertChain(ctx, pqChain)
				require.NoError(t, err)
				keys = append(keys, pqAS.Key)
			}

			gen := trust.SignerGen{IA: ia, DB: tdb, KeyRing: keys}
			signers, err := gen.Generate(ctx)
			require.NoError(t, err)
			require.Len(t, signers, len(keys))
			for _, s := range signers {
				// Every signer built from this code uses the rule, for
				// every algorithm.
				assert.Equal(t, tc.keyID, s.TRCID)
				assert.Equal(t, tc.onlyECDSA, s.KeyIDTRCOnlyECDSA)
				assert.Equal(t, latest.TRC.ID, s.LatestTRC.ID)
				require.Len(t, s.ChainPath, 3)

				msg, err := s.Sign(ctx, []byte("body"))
				require.NoError(t, err)
				hdr, err := signed.ExtractUnverifiedHeader(msg)
				require.NoError(t, err)
				var keyID cppb.VerificationKeyID
				require.NoError(t, proto.Unmarshal(hdr.VerificationKeyID, &keyID))
				assert.Equal(t, uint64(tc.keyID.Serial), keyID.TrcSerial)
				assert.Equal(t, uint64(tc.keyID.Base), keyID.TrcBase)
			}
		})
	}
}
