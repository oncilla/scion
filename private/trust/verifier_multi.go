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
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"slices"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
)

var _ seg.EntryVerifier = Verifier{}

// VerifyPrimary verifies the primary signature of a multi-signed message and
// returns the certificate path it verified with.
func (v Verifier) VerifyPrimary(ctx context.Context, msg *cryptopb.SignedMessage,
	associatedData ...[]byte) seg.SignatureResult {

	r := seg.SignatureResult{}
	if hdr, err := signed.ExtractUnverifiedHeader(msg); err == nil {
		r.Algorithm, _ = (*signed.Header)(hdr).AlgorithmOID()
	}
	chain, err := v.verifyWithKeyID(ctx, msg, func(h *signed.UnverifiedHeader) []byte {
		return h.VerificationKeyID
	}, func(chain []*x509.Certificate) error {
		_, err := signed.Verify(msg, chain[0].PublicKey, associatedData...)
		return err
	})
	return v.result(ctx, r, chain, err)
}

// VerifyAdditional verifies an additional signature and returns the
// certificate path it verified with. If the TRC referenced by the key ID is
// not available, the status is SignatureTRCUnavailable.
func (v Verifier) VerifyAdditional(ctx context.Context, sig *cryptopb.AdditionalSignature,
	label string, parts ...[]byte) seg.SignatureResult {

	r := seg.SignatureResult{}
	hdr, err := signed.ExtractAdditionalHeader(sig)
	if err != nil {
		return seg.SignatureResult{Status: seg.SignatureInvalid, Err: err}
	}
	r.Algorithm = hdr.SignatureAlgorithmOID
	// The key ID lookup works on a SignedMessage; the additional signature
	// has the same header_and_body layout.
	msg := &cryptopb.SignedMessage{HeaderAndBody: sig.HeaderAndBody, Signature: sig.Signature}
	chain, err := v.verifyWithKeyID(ctx, msg, func(h *signed.UnverifiedHeader) []byte {
		return h.VerificationKeyID
	}, func(chain []*x509.Certificate) error {
		_, err := signed.VerifyAdditional(sig, chain[0].PublicKey, label, parts...)
		return err
	})
	if err == nil {
		err = v.checkKeyIDTRC(ctx, hdr)
	}
	return v.result(ctx, r, chain, err)
}

// checkKeyIDTRC checks that the TRC the key ID of an additional signature
// references lists its algorithm. The TRC has been made available by
// verifyWithKeyID; if it is not stored, it is unavailable.
func (v Verifier) checkKeyIDTRC(ctx context.Context, hdr *signed.Header) error {
	var keyID cppb.VerificationKeyID
	if err := proto.Unmarshal(hdr.VerificationKeyID, &keyID); err != nil {
		return serrors.Wrap("parsing verification key ID", err)
	}
	id := cppki.TRCID{
		ISD:    addr.IA(keyID.IsdAs).ISD(),
		Base:   scrypto.Version(keyID.TrcBase),   // nolint - name from published protobuf
		Serial: scrypto.Version(keyID.TrcSerial), // nolint - name from published protobuf
	}
	trc, err := v.Engine.GetSignedTRC(ctx, id, Server(v.BoundServer))
	if err != nil || trc.IsZero() {
		return serrors.JoinNoStack(ErrTRCUnavailable,
			serrors.New("TRC referenced by key ID not available", "id", id, "err", err))
	}
	if !trc.TRC.AlgorithmPolicy().Allows(hdr.SignatureAlgorithmOID) {
		return serrors.New("key ID references a TRC that does not list the algorithm",
			"id", id, "algorithm", sigalg.Name(hdr.SignatureAlgorithmOID))
	}
	return nil
}

func (v Verifier) result(ctx context.Context, r seg.SignatureResult, chain []*x509.Certificate,
	err error) seg.SignatureResult {

	switch {
	case errors.Is(err, ErrTRCUnavailable):
		r.Status, r.Err = seg.SignatureTRCUnavailable, err
		return r
	case err != nil:
		r.Status, r.Err = seg.SignatureInvalid, err
		return r
	}
	path, err := v.chainPath(ctx, chain)
	if err != nil {
		r.Status, r.Err = seg.SignatureInvalid, err
		return r
	}
	r.Status, r.ChainPath = seg.SignatureValid, path
	return r
}

// chainPath extends the chain with the root certificate of an active TRC that
// issued its CA certificate.
func (v Verifier) chainPath(ctx context.Context, chain []*x509.Certificate) (
	[]*x509.Certificate, error) {

	ia, err := cppki.ExtractIA(chain[0].Subject)
	if err != nil {
		return nil, err
	}
	trcs, err := v.activeTRCs(ctx, ia.ISD())
	if err != nil {
		return nil, err
	}
	return chainPath(chain, trcs)
}

func (v Verifier) activeTRCs(ctx context.Context, isd addr.ISD) ([]cppki.SignedTRC, error) {
	latest, err := v.Engine.GetSignedTRC(ctx, cppki.TRCID{
		ISD:    isd,
		Base:   scrypto.LatestVer,
		Serial: scrypto.LatestVer,
	}, Server(v.BoundServer))
	if err != nil {
		return nil, err
	}
	if latest.IsZero() {
		return nil, serrors.New("no TRC available", "isd", isd)
	}
	now := time.Now()
	if !latest.TRC.Validity.Contains(now) {
		return nil, serrors.New("latest TRC not active", "id", latest.TRC.ID)
	}
	if !latest.TRC.InGracePeriod(now) {
		return []cppki.SignedTRC{latest}, nil
	}
	pred, err := v.Engine.GetSignedTRC(ctx, cppki.TRCID{
		ISD:    isd,
		Base:   latest.TRC.ID.Base,
		Serial: latest.TRC.ID.Serial - 1,
	}, Server(v.BoundServer))
	if err != nil || pred.IsZero() {
		// The predecessor is not needed for the latest policy.
		return []cppki.SignedTRC{latest}, nil
	}
	return []cppki.SignedTRC{latest, pred}, nil
}

// EntryPolicies returns the signature policies of the active TRCs of the ISD.
func (v Verifier) EntryPolicies(ctx context.Context, isd addr.ISD) ([]seg.EntryPolicy, error) {
	trcs, err := v.activeTRCs(ctx, isd)
	if err != nil {
		return nil, err
	}
	policies := make([]seg.EntryPolicy, 0, len(trcs))
	for _, t := range trcs {
		policies = append(policies, seg.PolicyFromTRC(&t.TRC))
	}
	return policies, nil
}

// StoredTRCPolicy returns the policy of the TRC if it is stored locally. It
// never fetches.
func (v Verifier) StoredTRCPolicy(ctx context.Context, id cppki.TRCID) (
	seg.EntryPolicy, bool, error) {

	trc, err := v.Engine.GetSignedTRC(ctx, id, Server(v.BoundServer))
	if err != nil {
		return seg.EntryPolicy{}, false, err
	}
	if trc.IsZero() {
		return seg.EntryPolicy{}, false, nil
	}
	return seg.PolicyFromTRC(&trc.TRC), true, nil
}

// FetchTRC makes the TRC available, fetching it and the TRCs between the
// latest stored one and it if needed (see Provider.NotifyTRC).
func (v Verifier) FetchTRC(ctx context.Context, id cppki.TRCID) error {
	if err := v.notifyTRC(ctx, id); err != nil {
		return serrors.JoinNoStack(ErrTRCUnavailable, err, "id", id)
	}
	return nil
}

// SupportsAlgorithm reports whether the verifier supports the algorithm.
func (v Verifier) SupportsAlgorithm(oid asn1.ObjectIdentifier) bool {
	if v.SupportedAlgorithms != nil {
		return slices.ContainsFunc(v.SupportedAlgorithms, oid.Equal)
	}
	return sigalg.Known(oid)
}
