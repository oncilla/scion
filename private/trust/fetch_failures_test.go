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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/cppki/pkitest"
	"github.com/scionproto/scion/private/trust"
)

func TestNotifyTRCNegativeCache(t *testing.T) {
	ctx := context.Background()
	m := pkitest.NewMigration(t, pkitest.MigrationOptions{})
	n1 := m.TRCN1.TRC.ID
	n2 := m.TRCN2.TRC.ID

	t.Run("failed fetch is not repeated within the TTL", func(t *testing.T) {
		w := newWorld(t)
		w.insertTRCs(m.TRCN)
		now := time.Now()
		cache := trust.NewTRCFetchFailures(time.Minute)
		cache.SetNow(func() time.Time { return now })
		p := w.provider()
		p.FailedTRCFetches = cache

		require.Error(t, p.NotifyTRC(ctx, n1))
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())
		err := p.NotifyTRC(ctx, n1)
		assert.ErrorIs(t, err, trust.ErrTRCFetchFailedRecently)
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())
		// A key ID with a higher serial needs the same TRC first.
		assert.ErrorIs(t, p.NotifyTRC(ctx, n2), trust.ErrTRCFetchFailedRecently)
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())

		// Per ISD: another ISD is not affected.
		other := cppki.TRCID{ISD: 2, Base: 1, Serial: 2}
		assert.NotErrorIs(t, p.NotifyTRC(ctx, other), trust.ErrTRCFetchFailedRecently)

		// After the TTL, the fetch is tried again, and succeeds.
		now = now.Add(time.Minute)
		w.fetcher.trcs[n1] = m.TRCN1
		require.NoError(t, p.NotifyTRC(ctx, n1))
		assert.EqualValues(t, 2, w.fetcher.trcCalls.Load())
	})
	t.Run("failed verification is remembered", func(t *testing.T) {
		w := newWorld(t)
		w.insertTRCs(m.TRCN)
		// A TRC N+1 that does not verify against N.
		bad := m.TRCN1
		bad.SignerInfos = bad.SignerInfos[:1]
		w.fetcher.trcs[n1] = bad
		p := w.provider()
		p.FailedTRCFetches = trust.NewTRCFetchFailures(0)
		assert.ErrorContains(t, p.NotifyTRC(ctx, n1), "verifying TRC update")
		assert.ErrorIs(t, p.NotifyTRC(ctx, n1), trust.ErrTRCFetchFailedRecently)
		assert.EqualValues(t, 1, w.fetcher.trcCalls.Load())
	})
	t.Run("without negative cache, every notification fetches", func(t *testing.T) {
		w := newWorld(t)
		w.insertTRCs(m.TRCN)
		p := w.provider()
		require.Error(t, p.NotifyTRC(ctx, n1))
		require.Error(t, p.NotifyTRC(ctx, n1))
		assert.EqualValues(t, 2, w.fetcher.trcCalls.Load())
	})
}
