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

package trcs

import (
	"bytes"

	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
)

// ErrTRCNRootsDropped indicates that a TRC drops a root certificate of TRC N
// while TRC N is still valid.
var ErrTRCNRootsDropped = serrors.New("TRC drops root certificates of TRC N during the freeze")

// CheckTRCNRoots checks the freeze of the TRC proposal: while TRC N, the
// newest TRC whose certificates all use ECDSA, is valid, every later TRC
// keeps TRC N's root certificates. Draft-15 relying parties stay on TRC N,
// and ECDSA AS certificates must keep chaining to its roots, otherwise those
// relying parties can no longer verify any signature.
//
// The check applies if the new TRC contains a non-ECDSA certificate (an
// ECDSA-only TRC is a new TRC N, which draft-15 relying parties can follow)
// and its validity starts before TRC N expires.
func CheckTRCNRoots(trc, trcN *cppki.TRC) error {
	if trcN == nil || trc.OnlyECDSA() || !trcN.OnlyECDSA() {
		return nil
	}
	if !trc.Validity.NotBefore.Before(trcN.Validity.NotAfter) {
		return nil
	}
	nRoots, err := trcN.RootCerts()
	if err != nil {
		return serrors.Wrap("loading root certificates of TRC N", err)
	}
	roots, err := trc.RootCerts()
	if err != nil {
		return serrors.Wrap("loading root certificates", err)
	}
	var dropped []string
	for _, r := range nRoots {
		found := false
		for _, c := range roots {
			if bytes.Equal(r.Raw, c.Raw) {
				found = true
				break
			}
		}
		if !found {
			dropped = append(dropped, r.Subject.CommonName)
		}
	}
	if len(dropped) > 0 {
		return serrors.JoinNoStack(ErrTRCNRootsDropped, nil,
			"trc_n", trcN.ID, "trc_n_not_after", trcN.Validity.NotAfter,
			"dropped", dropped)
	}
	return nil
}
