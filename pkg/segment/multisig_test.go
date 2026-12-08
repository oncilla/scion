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
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

// The tests below use SignatureUnsupported for results that should count
// toward a suite without a chain: a skipped signature satisfies its suite.
// Chain-based suite membership (SUITE-7) is covered in private/trust.
func TestCheckEntryPolicy(t *testing.T) {
	es, ml, ml87 := sigalg.ECDSAWithSHA384, sigalg.MLDSA65, sigalg.MLDSA87
	unknown := asn1.ObjectIdentifier{1, 2, 3, 4, 5}
	stage1 := EntryPolicy{
		Algorithms: cppki.SignatureAlgorithmPolicy{
			Required: []asn1.ObjectIdentifier{es},
			Optional: []asn1.ObjectIdentifier{ml},
		},
		Suites: []cppki.SignatureSuite{{es}},
	}
	stage2 := stage1
	stage2.Suites = []cppki.SignatureSuite{{es}, {ml}}
	stage3 := EntryPolicy{
		Algorithms: cppki.SignatureAlgorithmPolicy{
			Required: []asn1.ObjectIdentifier{es, ml},
		},
		Suites: []cppki.SignatureSuite{{es}, {ml}},
	}
	primary := SignatureResult{Algorithm: es, Status: SignatureUnsupported}

	testCases := map[string]struct {
		policy EntryPolicy
		adds   []SignatureResult
		msg    string
	}{
		"legacy entry": {policy: stage1},
		"unknown algorithm ignored": {
			policy: stage1,
			adds:   []SignatureResult{{Algorithm: unknown, Status: SignatureUnsupported}},
		},
		"unlisted algorithm ignored even if invalid": {
			policy: stage1,
			adds:   []SignatureResult{{Algorithm: ml87, Status: SignatureInvalid}},
		},
		"optional invalid rejects": {
			policy: stage1,
			adds:   []SignatureResult{{Algorithm: ml, Status: SignatureInvalid}},
			msg:    "optional signature not valid",
		},
		"optional TRC unavailable skipped": {
			policy: stage1,
			adds:   []SignatureResult{{Algorithm: ml, Status: SignatureTRCUnavailable}},
		},
		"optional TRC unavailable does not satisfy suite": {
			policy: stage2,
			adds:   []SignatureResult{{Algorithm: ml, Status: SignatureTRCUnavailable}},
			msg:    "suites not satisfied",
		},
		"optional unsupported satisfies suite": {
			policy: stage2,
			adds:   []SignatureResult{{Algorithm: ml, Status: SignatureUnsupported}},
		},
		"valid signature without chain in suite does not count": {
			policy: stage2,
			adds:   []SignatureResult{{Algorithm: ml, Status: SignatureValid}},
			msg:    "suites not satisfied",
		},
		"required unsupported rejects": {
			policy: stage3,
			adds:   []SignatureResult{{Algorithm: ml, Status: SignatureUnsupported}},
			msg:    "required signature not valid",
		},
		"required TRC unavailable rejects": {
			policy: stage3,
			adds:   []SignatureResult{{Algorithm: ml, Status: SignatureTRCUnavailable}},
			msg:    "required signature not valid",
		},
		"missing suite": {
			policy: stage2,
			msg:    "suites not satisfied",
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			err := CheckEntryPolicy(tc.policy, primary, tc.adds)
			if tc.msg == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.msg)
		})
	}
}

func TestCheckManifest(t *testing.T) {
	es, ml := sigalg.ECDSAWithSHA384, sigalg.MLDSA65
	p := SignatureResult{Algorithm: es}
	a := []SignatureResult{{Algorithm: ml}}
	m := &SignatureManifest{Algorithms: []asn1.ObjectIdentifier{es, ml}}

	assert.NoError(t, checkManifest(nil, p, nil), "legacy entry")
	assert.ErrorContains(t, checkManifest(nil, p, a), "without signature manifest")
	assert.NoError(t, checkManifest(m, p, a))
	assert.ErrorContains(t, checkManifest(m, p, nil), "missing")
	assert.ErrorContains(t, checkManifest(
		&SignatureManifest{Algorithms: []asn1.ObjectIdentifier{es}}, p, a),
		"not in manifest")
	assert.ErrorContains(t, checkManifest(m, p, append(a, a...)), "same algorithm")
	assert.ErrorContains(t, checkManifest(
		&SignatureManifest{Algorithms: []asn1.ObjectIdentifier{es, ml, ml}}, p, a),
		"duplicate")
}
