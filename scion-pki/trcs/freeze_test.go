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

package trcs_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/scionproto/scion/pkg/scrypto/cppki/pkitest"
	"github.com/scionproto/scion/scion-pki/trcs"
)

func TestCheckTRCNRoots(t *testing.T) {
	now := time.Now()
	t.Run("roots of N kept", func(t *testing.T) {
		m := pkitest.NewMigration(t, pkitest.MigrationOptions{})
		assert.NoError(t, trcs.CheckTRCNRoots(&m.TRCN1.TRC, &m.TRCN.TRC))
		assert.NoError(t, trcs.CheckTRCNRoots(&m.TRCN2.TRC, &m.TRCN.TRC))
	})
	t.Run("roots of N dropped while N is valid", func(t *testing.T) {
		m := pkitest.NewMigration(t, pkitest.MigrationOptions{DropNRoots: true})
		err := trcs.CheckTRCNRoots(&m.TRCN1.TRC, &m.TRCN.TRC)
		assert.ErrorIs(t, err, trcs.ErrTRCNRootsDropped)
		assert.ErrorContains(t, err, "root")
	})
	t.Run("roots of N dropped after N expired", func(t *testing.T) {
		m := pkitest.NewMigration(t, pkitest.MigrationOptions{
			DropNRoots:   true,
			TRCNValidity: pkitest.Validity(now.Add(-48*time.Hour), 24*time.Hour),
			NextValidity: pkitest.Validity(now.Add(-time.Hour), 365*24*time.Hour),
		})
		assert.NoError(t, trcs.CheckTRCNRoots(&m.TRCN1.TRC, &m.TRCN.TRC))
	})
	t.Run("ECDSA-only update is a new TRC N", func(t *testing.T) {
		m := pkitest.NewMigration(t, pkitest.MigrationOptions{DropNRoots: true})
		// LegacyUpdate keeps the roots, but an ECDSA-only TRC may replace
		// them: draft-15 relying parties follow it.
		assert.NoError(t, trcs.CheckTRCNRoots(&m.LegacyUpdate.TRC, &m.TRCN.TRC))
	})
	t.Run("TRC N must be ECDSA-only", func(t *testing.T) {
		m := pkitest.NewMigration(t, pkitest.MigrationOptions{DropNRoots: true})
		// N+1 is not TRC N; nothing to check against.
		assert.NoError(t, trcs.CheckTRCNRoots(&m.TRCN2.TRC, &m.TRCN1.TRC))
	})
}
