// Copyright 2020 Anapaya Systems
// Copyright 2025 SCION Association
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
	"crypto"
	"crypto/x509"
	"slices"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	"github.com/scionproto/scion/private/trust/internal/metrics"
)

// KeyRing provides private keys.
type KeyRing interface {
	PrivateKeys(ctx context.Context) ([]crypto.Signer, error)
}

// SignerGen generates signers from the keys available in key dir.
type SignerGen struct {
	IA      addr.IA
	KeyRing KeyRing
	DB      DB // FIXME(roosd): Eventually this should use a crypto provider

	// ExtKeyUsage filters the available certificates for specific key usage types.
	// If ExtKeyUsage is not ExtKeyUsageAny, Generate will return a Signer with
	// a certificate supporting this usage type (if one exists).
	ExtKeyUsage x509.ExtKeyUsage
}

// Generate fetches private keys from the key ring and searches active
// certificate chains that authenticate the corresponding public key. The
// returned signer uses the private key which is backed by the certificate chain
// with the highest expiration time.
func (s SignerGen) Generate(ctx context.Context) ([]Signer, error) {
	l := metrics.SignerLabels{}
	keys, err := s.KeyRing.PrivateKeys(ctx)
	if err != nil {
		metrics.Signer.Generate(l.WithResult(metrics.ErrKey)).Inc()
		return nil, err
	}
	if len(keys) == 0 {
		metrics.Signer.Generate(l.WithResult(metrics.ErrKey)).Inc()
		return nil, serrors.New("no private key found")
	}

	trcs, res, err := activeTRCs(ctx, s.DB, s.IA.ISD())
	if err != nil {
		metrics.Signer.Generate(l.WithResult(res)).Inc()
		return nil, serrors.Wrap("loading TRC", err)
	}

	keyIDTRC, err := pinnedTRC(ctx, s.DB, trcs[0].TRC, time.Now())
	if err != nil {
		metrics.Signer.Generate(l.WithResult(metrics.ErrDB)).Inc()
		return nil, serrors.Wrap("determining TRC for key ID", err)
	}

	var bests []Signer
	for _, key := range keys {
		signer, err := s.bestForKey(ctx, key, trcs, keyIDTRC)
		if err != nil {
			metrics.Signer.Generate(l.WithResult(metrics.ErrDB)).Inc()
			return nil, err
		}
		if signer == nil {
			continue
		}
		bests = append(bests, *signer)
	}
	if len(bests) == 0 {
		metrics.Signer.Generate(l.WithResult(metrics.ErrNotFound)).Inc()
		return nil, serrors.New("no certificate found", "num_private_keys", len(keys))
	}
	metrics.Signer.Generate(l.WithResult(metrics.Success)).Inc()
	return bests, nil
}

func (s *SignerGen) bestForKey(
	ctx context.Context,
	key crypto.Signer,
	trcs []cppki.SignedTRC,
	keyIDTRC cppki.TRC,
) (*Signer, error) {
	// FIXME(roosd): We currently take the sha1 sum of the public key.
	// The final implementation needs to be smarter than that, but this
	// requires a proper design that also considers certificate renewal.
	skid, err := cppki.SubjectKeyID(key.Public())
	if err != nil {
		// Do not return an error. We might still find a key with a matching
		// certificate later on.
		return nil, nil
	}
	algo, err := signed.SelectSignatureAlgorithm(key.Public())
	if err != nil {
		return nil, err
	}
	algoOID, err := sigalg.ForPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	now := time.Now()
	chains, err := s.DB.Chains(ctx, ChainQuery{
		IA:           s.IA,
		SubjectKeyID: skid,
		Validity: cppki.Validity{
			NotBefore: now,
			NotAfter:  now,
		},
	})
	if err != nil {
		// TODO	metrics.Signer.Generate(l.WithResult(metrics.ErrDB)).Inc()
		return nil, err
	}
	if s.ExtKeyUsage != x509.ExtKeyUsageAny {
		chains = filterChains(chains, s.ExtKeyUsage)
	}
	chain := bestChain(&trcs[0].TRC, chains)
	if chain == nil && len(trcs) == 1 {
		return nil, nil
	}
	var inGrace bool
	// Attempt to find a chain that is verifiable only in grace period. If we
	// have not found a chain yet.
	if chain == nil && len(trcs) == 2 {
		chain = bestChain(&trcs[1].TRC, chains)
		if chain == nil {
			return nil, nil
		}
		inGrace = true
	}
	expiry := minTime(chain[0].NotAfter, trcs[0].TRC.Validity.NotAfter)
	if inGrace {
		// In the grace period the expiry is the minimum of the chain expiry,
		// the grace period defined in the new TRC, and the expiry of the
		// previous TRC.
		expiry = minTime(
			minTime(chain[0].NotAfter, trcs[0].TRC.GracePeriodEnd()),
			trcs[1].TRC.Validity.NotAfter,
		)
	}
	path, err := chainPath(chain, trcs)
	if err != nil {
		return nil, err
	}
	return &Signer{
		PrivateKey:        key,
		Algorithm:         algo,
		AlgorithmOID:      algoOID,
		IA:                s.IA,
		TRCID:             keyIDTRC.ID,
		LatestTRC:         trcs[0].TRC,
		ChainPath:         path,
		KeyIDTRCOnlyECDSA: keyIDTRC.OnlyECDSA(),
		Subject:           chain[0].Subject,
		Chain:             chain,
		SubjectKeyID:      chain[0].SubjectKeyId,
		Expiration:        expiry,
		ChainValidity: cppki.Validity{
			NotBefore: chain[0].NotBefore,
			NotAfter:  chain[0].NotAfter,
		},
		InGrace: inGrace,
	}, nil
}

// filterChains returns only the chains with matching key usage.
func filterChains(chains [][]*x509.Certificate, keyUsage x509.ExtKeyUsage) [][]*x509.Certificate {
	filtered := make([][]*x509.Certificate, 0, len(chains))
	for _, chain := range chains {
		if err := verifyExtendedKeyUsage(chain[0], keyUsage); err != nil {
			continue
		}
		filtered = append(filtered, chain)
	}
	return filtered
}

func bestChain(trc *cppki.TRC, chains [][]*x509.Certificate) []*x509.Certificate {
	opts := cppki.VerifyOptions{TRC: []*cppki.TRC{trc}}
	var best []*x509.Certificate
	for _, chain := range chains {
		if err := cppki.VerifyChain(chain, opts); err != nil {
			continue
		}
		if len(best) > 0 && chain[0].NotAfter.Before(best[0].NotAfter) {
			continue
		}
		best = chain
	}
	return best
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// pinnedTRC returns the TRC that signers reference in their key IDs: TRC N,
// the newest TRC of the ISD whose certificates all use ECDSA, as long as it
// has not expired, and the latest TRC otherwise.
//
// TRC N is the last TRC that draft-15 relying parties can verify. They reject
// any signature whose key ID references a TRC they cannot get, so pinning the
// key ID to TRC N keeps their view working while it is valid. Upgraded
// verifiers ignore the serial for chain validation, so the pin is harmless
// for them. For ISDs that only ever use ECDSA, TRC N is the latest TRC, and
// nothing changes. The pin applies to every signer, whatever the key's
// algorithm and whatever message it signs.
//
// Only TRCs of the same base as the latest TRC are considered. If the local
// store has a gap before TRC N is found, the latest TRC is used.
func pinnedTRC(ctx context.Context, db DB, latest cppki.TRC, now time.Time) (cppki.TRC, error) {
	if latest.OnlyECDSA() {
		return latest, nil
	}
	for serial := latest.ID.Serial - 1; serial >= latest.ID.Base && serial > 0; serial-- {
		trc, err := db.SignedTRC(ctx, cppki.TRCID{
			ISD:    latest.ID.ISD,
			Base:   latest.ID.Base,
			Serial: serial,
		})
		if err != nil {
			return cppki.TRC{}, err
		}
		if trc.IsZero() {
			// Gap in the local TRC store; we cannot determine TRC N.
			return latest, nil
		}
		if !trc.TRC.OnlyECDSA() {
			continue
		}
		if !now.Before(trc.TRC.Validity.NotAfter) {
			return latest, nil
		}
		return trc.TRC, nil
	}
	return latest, nil
}

// chainPath returns the chain extended with the root certificate it verifies
// against in one of the TRCs.
func chainPath(chain []*x509.Certificate, trcs []cppki.SignedTRC) ([]*x509.Certificate, error) {
	for _, trc := range trcs {
		roots, err := trc.TRC.RootCerts()
		if err != nil {
			return nil, err
		}
		for _, root := range roots {
			if chain[1].CheckSignatureFrom(root) == nil {
				return append(slices.Clone(chain), root), nil
			}
		}
	}
	return nil, serrors.New("no root certificate for chain")
}
