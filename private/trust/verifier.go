// Copyright 2020 Anapaya Systems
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
	"fmt"
	"math/rand/v2"
	"net"
	"time"

	"github.com/patrickmn/go-cache"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	libmetrics "github.com/scionproto/scion/pkg/metrics"
	"github.com/scionproto/scion/pkg/private/prom"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	"github.com/scionproto/scion/private/trust/internal/metrics"
)

const defaultCacheExpiration = time.Minute

// Verifier is used to verify control plane messages using the AS cert
// stored in the database.
type Verifier struct {
	// BoundIA when non-zero makes sure that only a signature originated from that IA
	// can be valid.
	BoundIA addr.IA
	// BoundServer binds a remote server to ask for missing crypto material.
	BoundServer net.Addr
	// BoundValidity binds the verifier to only use certificates that are valid
	// at the specified time.
	BoundValidity cppki.Validity
	// Engine provides verified certificate chains.
	Engine Provider

	// SupportedAlgorithms restricts the signature algorithms the verifier
	// supports for additional signatures. If nil, every algorithm
	// implemented in sigalg is supported. This is mainly for testing.
	SupportedAlgorithms []asn1.ObjectIdentifier

	// Cache keeps track of recently used certificates. If nil no cache is used.
	// This API is experimental.
	Cache              *cache.Cache
	CacheHits          libmetrics.Counter
	MaxCacheExpiration time.Duration
}

// ErrTRCUnavailable indicates that the TRC referenced by a key ID could not
// be fetched or verified.
var ErrTRCUnavailable = serrors.New("TRC unavailable")

// Verify verifies the signature of the msg.
func (v Verifier) Verify(ctx context.Context, signedMsg *cryptopb.SignedMessage,
	associatedData ...[]byte) (*signed.Message, error) {

	var msg *signed.Message
	_, err := v.verifyWithKeyID(ctx, signedMsg, func(hdr *signed.UnverifiedHeader) []byte {
		return hdr.VerificationKeyID
	}, func(chain []*x509.Certificate) error {
		var err error
		msg, err = signed.Verify(signedMsg, chain[0].PublicKey, associatedData...)
		return err
	})
	return msg, err
}

// verifyWithKeyID resolves the key ID of the message and verifies it with
// check against every matching chain. It returns the chain that verified.
func (v Verifier) verifyWithKeyID(ctx context.Context, signedMsg *cryptopb.SignedMessage,
	keyIDFn func(*signed.UnverifiedHeader) []byte,
	check func([]*x509.Certificate) error) ([]*x509.Certificate, error) {

	l := metrics.VerifierLabels{}
	hdr, err := signed.ExtractUnverifiedHeader(signedMsg)
	if err != nil {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrValidate)).Inc()
		return nil, err
	}

	var keyID cppb.VerificationKeyID
	if err := proto.Unmarshal(keyIDFn(hdr), &keyID); err != nil {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrValidate)).Inc()
		return nil, serrors.Wrap("parsing verification key ID", err)
	}
	if len(keyID.SubjectKeyId) == 0 {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrValidate)).Inc()
		return nil, serrors.Wrap("subject key ID must be set", err)
	}
	ia := addr.IA(keyID.IsdAs)
	if !v.BoundIA.IsZero() && !v.BoundIA.Equal(ia) {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrValidate)).Inc()
		return nil, serrors.New("does not match bound ISD-AS", "expected", v.BoundIA, "actual", ia)
	}
	if ia.IsWildcard() {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrValidate)).Inc()
		return nil, serrors.New("ISD-AS must not contain wildcard", "isd_as", ia)
	}
	if v.Engine == nil {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrInternal)).Inc()
		return nil, serrors.New("nil engine that provides cert chains")
	}
	id := cppki.TRCID{ISD: ia.ISD(),
		Base:   scrypto.Version(keyID.TrcBase),   // nolint - name from published protobuf
		Serial: scrypto.Version(keyID.TrcSerial), // nolint - name from published protobuf
	}
	if err := v.notifyTRC(ctx, id); err != nil {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrInternal)).Inc()
		return nil, serrors.JoinNoStack(ErrTRCUnavailable,
			serrors.Wrap("reporting TRC", err, "id", id))
	}
	query := ChainQuery{
		IA:           ia,
		SubjectKeyID: keyID.SubjectKeyId,
		Validity:     v.BoundValidity,
	}
	chains, err := v.getChains(ctx, query)
	if err != nil {
		metrics.Verifier.Verify(l.WithResult(metrics.ErrInternal)).Inc()
		return nil, serrors.Wrap("getting chains", err,
			"query.isd_as", query.IA,
			"query.subject_key_id", fmt.Sprintf("%x", query.SubjectKeyID),
			"query.validity", query.Validity.String(),
		)
	}
	for _, c := range chains {
		if err := check(c); err == nil {
			metrics.Verifier.Verify(l.WithResult(metrics.Success)).Inc()
			return c, nil
		}
	}
	metrics.Verifier.Verify(l.WithResult(metrics.ErrNotFound)).Inc()
	return nil, serrors.New("no chain in database can verify signature",
		"query.isd_as", query.IA,
		"query.subject_key_id", fmt.Sprintf("%x", query.SubjectKeyID),
		"query.validity", query.Validity.String(),
	)
}

func (v *Verifier) notifyTRC(ctx context.Context, id cppki.TRCID) error {
	key := fmt.Sprintf("notify-%s", id)
	_, ok := v.cacheGet(key, "notify_trc")
	if ok {
		return nil
	}
	if err := v.Engine.NotifyTRC(ctx, id, Server(v.BoundServer)); err != nil {
		return err
	}
	v.cacheAdd(key, struct{}{}, time.Minute)
	return nil
}

func (v *Verifier) getChains(ctx context.Context, q ChainQuery) ([][]*x509.Certificate, error) {
	key := fmt.Sprintf("chain-%s-%x", q.IA, q.SubjectKeyID)

	cachedChains, ok := v.cacheGet(key, "chains")
	if ok {
		return cachedChains.([][]*x509.Certificate), nil
	}

	chains, err := v.Engine.GetChains(ctx, q, Server(v.BoundServer))
	if err != nil {
		return nil, err
	}
	if len(chains) != 0 {
		v.cacheAdd(key, chains, v.cacheExpiration(chains))
	}
	return chains, nil
}

func (v *Verifier) cacheGet(key string, reqType string) (any, bool) {
	if v.Cache == nil {
		return nil, false
	}
	result, ok := v.Cache.Get(key)

	resultValue := "hit"
	if !ok {
		resultValue = "miss"
	}
	libmetrics.CounterInc(libmetrics.CounterWith(v.CacheHits,
		"type", reqType,
		prom.LabelResult, resultValue,
	))

	return result, ok
}

func (v *Verifier) cacheAdd(key string, value any, d time.Duration) {
	if v.Cache == nil {
		return
	}
	v.Cache.Add(key, value, d) //nolint:errcheck // XXX(matzf): could use Set, subtle difference
}

func (v *Verifier) cacheExpiration(chains [][]*x509.Certificate) time.Duration {
	dur := v.MaxCacheExpiration
	if dur == 0 {
		dur = defaultCacheExpiration
	}
	validity := time.Duration(rand.Int64N(int64(dur-(dur/2))) + int64(dur/2))
	expiration := time.Now().Add(validity)
	for _, chain := range chains {
		if notAfter := chain[0].NotAfter; notAfter.Before(expiration) {
			expiration = notAfter
		}
	}
	return time.Until(expiration)
}
