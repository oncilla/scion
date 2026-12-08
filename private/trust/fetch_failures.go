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

package trust

import (
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto"
)

// DefaultTRCFetchFailureTTL is how long a failed TRC fetch is remembered by
// default.
const DefaultTRCFetchFailureTTL = time.Minute

// ErrTRCFetchFailedRecently is returned by NotifyTRC if fetching a TRC failed
// recently, and it is not tried again yet.
var ErrTRCFetchFailedRecently = serrors.New("TRC fetch failed recently")

// TRCFetchFailures is a negative cache for TRC fetches. It remembers, per ISD
// and serial, that fetching or verifying a TRC failed, for a short time.
//
// Every key ID that references a newer TRC triggers a fetch. Without this
// cache, entries whose key IDs reference a TRC that cannot be fetched (for
// example, junk signatures with an invented serial) would trigger one fetch
// per verification.
//
// The zero value is not usable; use NewTRCFetchFailures. A nil
// *TRCFetchFailures remembers nothing. It is safe for concurrent use.
type TRCFetchFailures struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[trcFetchKey]time.Time
}

type trcFetchKey struct {
	isd    addr.ISD
	serial scrypto.Version
}

// NewTRCFetchFailures returns a negative cache whose entries expire after
// ttl. A non-positive ttl selects DefaultTRCFetchFailureTTL.
func NewTRCFetchFailures(ttl time.Duration) *TRCFetchFailures {
	if ttl <= 0 {
		ttl = DefaultTRCFetchFailureTTL
	}
	return &TRCFetchFailures{
		ttl:     ttl,
		now:     time.Now,
		entries: map[trcFetchKey]time.Time{},
	}
}

// failedRecently reports whether fetching the TRC with the serial failed
// within the TTL.
func (c *TRCFetchFailures) failedRecently(isd addr.ISD, serial scrypto.Version) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k := trcFetchKey{isd: isd, serial: serial}
	until, ok := c.entries[k]
	if !ok {
		return false
	}
	if !c.now().Before(until) {
		delete(c.entries, k)
		return false
	}
	return true
}

// add records a failed fetch.
func (c *TRCFetchFailures) add(isd addr.ISD, serial scrypto.Version) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	// Drop expired entries so that the map stays small even if many
	// different serials are referenced.
	for k, until := range c.entries {
		if !now.Before(until) {
			delete(c.entries, k)
		}
	}
	c.entries[trcFetchKey{isd: isd, serial: serial}] = now.Add(c.ttl)
}
