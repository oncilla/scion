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
	"encoding/asn1"
	"slices"
	"time"

	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	seg "github.com/scionproto/scion/pkg/segment"
)

// SelectEntrySigners selects the signers for an AS entry according to the
// policy of the latest TRC of the signers' ISD:
//
//   - The primary signature uses an algorithm from the first suite, with a
//     chain inside that suite (SUITE-3, SUITE-7).
//   - For every further suite that the chosen signers do not satisfy yet, a
//     signer with a chain inside that suite is added.
//   - Signers for the algorithms in extra are added if available (local
//     policy).
//   - Only algorithms in the TRC's signatureAlgorithms are used, and no
//     algorithm twice. An additional signer is only used if the TRC its key
//     ID references lists its algorithm.
//
// Among several candidates, the one whose chain expires last is chosen. Only
// signers whose validity covers the given validity are considered.
//
// The primary uses the legacy encoding while its key ID references a TRC whose
// certificates all use ECDSA (TRC N, see pinnedTRC), and the v2 encoding
// otherwise. The manifest is
// set if the TRC has a signatureAlgorithms or signatureSuites field, or if
// there are additional signatures. For ISDs without the new fields and
// without extra algorithms, the result is a single legacy primary signer,
// which produces entries exactly as before.
func SelectEntrySigners(signers []Signer, validity cppki.Validity,
	extra []asn1.ObjectIdentifier) (seg.EntrySigners, time.Time, error) {

	var candidates []Signer
	for _, s := range signers {
		if s.Validity().Covers(validity) {
			candidates = append(candidates, s)
		}
	}
	if len(candidates) == 0 {
		return seg.EntrySigners{}, time.Time{},
			serrors.New("no signer covers the given validity")
	}
	// Use the policy of the newest TRC known to the signers.
	trc := candidates[0].LatestTRC
	for _, c := range candidates[1:] {
		if c.LatestTRC.ID.Serial > trc.ID.Serial {
			trc = c.LatestTRC
		}
	}
	policy := trc.AlgorithmPolicy()
	suites := trc.Suites()
	candidates = slices.DeleteFunc(candidates, func(s Signer) bool {
		return !policy.Allows(s.SignatureAlgorithm())
	})
	suitesOf := func(s Signer) []int {
		if len(s.ChainPath) == 0 {
			// Without path information, fall back to the leaf key.
			var r []int
			for i, suite := range suites {
				if suite.Contains(s.SignatureAlgorithm()) {
					r = append(r, i)
				}
			}
			return r
		}
		return cppki.SuitesForChain(suites, s.ChainPath)
	}
	best := func(pred func(Signer) bool) (Signer, bool) {
		var b Signer
		found := false
		for _, c := range candidates {
			if !pred(c) {
				continue
			}
			if !found || c.Expiration.After(b.Expiration) {
				b, found = c, true
			}
		}
		return b, found
	}

	primary, ok := best(func(s Signer) bool {
		// While pinned, prefer a signer that can produce a legacy primary.
		return slices.Contains(suitesOf(s), 0) && (s.LegacyPrimary() || !s.KeyIDTRCOnlyECDSA)
	})
	if !ok {
		primary, ok = best(func(s Signer) bool { return slices.Contains(suitesOf(s), 0) })
	}
	if !ok {
		return seg.EntrySigners{}, time.Time{},
			serrors.New("no signer for the first signature suite")
	}
	chosen := []Signer{primary}
	used := func(a asn1.ObjectIdentifier) bool {
		return slices.ContainsFunc(chosen, func(s Signer) bool {
			return s.SignatureAlgorithm().Equal(a)
		})
	}
	covered := func(si int) bool {
		return slices.ContainsFunc(chosen, func(s Signer) bool {
			return slices.Contains(suitesOf(s), si)
		})
	}
	// An additional signature's key ID references the signer's latest TRC
	// (see Signer.EntryHeader), which must list its algorithm, so that a
	// verifier that lacks the TRC finds it with a single fetch.
	listedInKeyIDTRC := func(s Signer) bool {
		return s.LatestTRC.AlgorithmPolicy().Allows(s.SignatureAlgorithm())
	}
	for si := range suites {
		if covered(si) {
			continue
		}
		s, ok := best(func(s Signer) bool {
			return !used(s.SignatureAlgorithm()) && slices.Contains(suitesOf(s), si) &&
				listedInKeyIDTRC(s)
		})
		if !ok {
			return seg.EntrySigners{}, time.Time{},
				serrors.New("no signer for signature suite", "suite", si)
		}
		chosen = append(chosen, s)
	}
	for _, a := range extra {
		if used(a) || !policy.Allows(a) {
			continue
		}
		if s, ok := best(func(s Signer) bool {
			return s.SignatureAlgorithm().Equal(a) && listedInKeyIDTRC(s)
		}); ok {
			chosen = append(chosen, s)
		}
	}

	expiration := primary.Expiration
	es := seg.EntrySigners{
		Primary:  primary,
		V2:       !primary.LegacyPrimary(),
		Manifest: trc.SignatureAlgorithms != nil || trc.SignatureSuites != nil,
	}
	for _, s := range chosen[1:] {
		es.Additional = append(es.Additional, s)
		if s.Expiration.Before(expiration) {
			expiration = s.Expiration
		}
	}
	return es, expiration, nil
}
