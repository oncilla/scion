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

package cppki_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/cppki/pkitest"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

var (
	es384   = sigalg.ECDSAWithSHA384
	mldsa65 = sigalg.MLDSA65
)

// pqFixture holds the certificates for the migration of the TRC proposal:
//
//	TRC N   (serial 1, base): legacy, ECDSA P-384 only, no policy.
//	TRC N+1 (serial 2): sensitive update, required={P-384}, optional={ML-DSA-65},
//	        every voter adds an ML-DSA certificate pointing to its ECDSA one,
//	        plus an ML-DSA root.
//	TRC N+2 (serial 3): regular update voted by the regular groups.
type pqFixture struct {
	validity               cppki.Validity
	s1, s2, r1, r2, root   pkitest.Cert
	s1m, s2m, r1m, r2m     pkitest.Cert
	rootM                  pkitest.Cert
	core                   []addr.AS
	ecdsaOnly, mldsaAndEC  []asn1.ObjectIdentifier
	trcN, trcN1, trcN2     cppki.TRC
	signedN, signedN1      cppki.SignedTRC
	signedN2               cppki.SignedTRC
	idxN1                  map[string]int
	nonVotingN1Signers     []pkitest.Cert
	regularVotersN2        []pkitest.Cert
	regularVoteIndicesN2   []int
	sensitiveVoteIndicesN1 []int
}

var ia110 = addr.MustParseIA("1-ff00:0:110")

func newPQFixture(t *testing.T) *pqFixture {
	t.Helper()
	f := &pqFixture{
		validity:   pkitest.Validity(time.Now().Add(-time.Hour), 365*24*time.Hour),
		core:       []addr.AS{ia110.AS()},
		ecdsaOnly:  []asn1.ObjectIdentifier{sigalg.ECDSAWithSHA256, es384, sigalg.ECDSAWithSHA512},
		mldsaAndEC: sigalg.Implemented(),
	}
	v := f.validity
	f.s1 = pkitest.Voting(t, cppki.Sensitive, es384, ia110, "s1", v, pkitest.VotingOptions{})
	f.s2 = pkitest.Voting(t, cppki.Sensitive, es384, ia110, "s2", v, pkitest.VotingOptions{})
	f.r1 = pkitest.Voting(t, cppki.Regular, es384, ia110, "r1", v, pkitest.VotingOptions{})
	f.r2 = pkitest.Voting(t, cppki.Regular, es384, ia110, "r2", v, pkitest.VotingOptions{})
	f.root = pkitest.Root(t, es384, ia110, "root", v)
	f.s1m = pkitest.Voting(t, cppki.Sensitive, mldsa65, ia110, "s1m", v,
		pkitest.VotingOptions{Related: f.s1.Cert})
	f.s2m = pkitest.Voting(t, cppki.Sensitive, mldsa65, ia110, "s2m", v,
		pkitest.VotingOptions{Related: f.s2.Cert})
	f.r1m = pkitest.Voting(t, cppki.Regular, mldsa65, ia110, "r1m", v,
		pkitest.VotingOptions{Related: f.r1.Cert})
	f.r2m = pkitest.Voting(t, cppki.Regular, mldsa65, ia110, "r2m", v,
		pkitest.VotingOptions{Related: f.r2.Cert})
	f.rootM = pkitest.Root(t, mldsa65, ia110, "root-mldsa", v)

	f.trcN = cppki.TRC{
		Version:           1,
		ID:                cppki.TRCID{ISD: 1, Base: 1, Serial: 1},
		Validity:          v,
		Quorum:            2,
		CoreASes:          f.core,
		AuthoritativeASes: f.core,
		Description:       "TRC N",
		Certificates:      pkitest.Certs(f.s1, f.s2, f.r1, f.r2, f.root),
	}
	f.signedN = pkitest.SignTRC(t, f.trcN, f.s1, f.s2, f.r1, f.r2)
	f.trcN = f.signedN.TRC

	f.trcN1 = cppki.TRC{
		Version:           1,
		ID:                cppki.TRCID{ISD: 1, Base: 1, Serial: 2},
		Validity:          v,
		GracePeriod:       time.Hour,
		Votes:             []int{0, 1},
		Quorum:            2,
		CoreASes:          f.core,
		AuthoritativeASes: f.core,
		Description:       "TRC N+1",
		Certificates: pkitest.Certs(f.s1, f.s2, f.r1, f.r2, f.root,
			f.s1m, f.s2m, f.r1m, f.r2m, f.rootM),
		SignatureAlgorithms: &cppki.SignatureAlgorithmPolicy{
			Required: []asn1.ObjectIdentifier{es384},
			Optional: []asn1.ObjectIdentifier{mldsa65},
		},
	}
	f.sensitiveVoteIndicesN1 = []int{0, 1}
	f.nonVotingN1Signers = []pkitest.Cert{f.s1m, f.s2m, f.r1m, f.r2m}
	f.signedN1 = pkitest.SignTRC(t, f.trcN1, f.s1, f.s2, f.s1m, f.s2m, f.r1m, f.r2m)
	f.trcN1 = f.signedN1.TRC

	f.trcN2 = f.trcN1
	f.trcN2.Raw = nil
	f.trcN2.ID.Serial = 3
	f.trcN2.Description = "TRC N+2"
	f.trcN2.Votes = []int{2, 3, 7, 8}
	f.regularVoteIndicesN2 = []int{2, 3, 7, 8}
	f.regularVotersN2 = []pkitest.Cert{f.r1, f.r2, f.r1m, f.r2m}
	f.signedN2 = pkitest.SignTRC(t, f.trcN2, f.regularVotersN2...)
	f.trcN2 = f.signedN2.TRC
	return f
}

func TestPQMigrationChain(t *testing.T) {
	f := newPQFixture(t)
	for name, supported := range map[string][]asn1.ObjectIdentifier{
		"ecdsa only":       f.ecdsaOnly,
		"ecdsa and ml-dsa": f.mldsaAndEC,
	} {
		t.Run(name, func(t *testing.T) {
			opt := cppki.WithSupportedAlgorithms(supported...)
			require.NoError(t, f.signedN.Verify(nil, opt))
			require.NoError(t, f.signedN1.Verify(&f.trcN, opt))
			require.NoError(t, f.signedN2.Verify(&f.trcN1, opt))
		})
	}
	// Draft-15 view: without the policy, the ML-DSA certificates are not
	// allowed (ALG-2 with the default policy).
	legacy := f.trcN1
	legacy.SignatureAlgorithms = nil
	assert.ErrorIs(t, legacy.Validate(), cppki.ErrAlgorithmNotAllowed)
}

func TestPQGroups(t *testing.T) {
	f := newPQFixture(t)
	groups, err := f.trcN1.VotingGroups()
	require.NoError(t, err)
	assert.Equal(t, []int{0, 5}, groups.Members(0))
	assert.Equal(t, []int{0, 5}, groups.Members(5))
	assert.Equal(t, []int{3, 8}, groups.Members(8))
	assert.Nil(t, groups.Members(4), "root certificates are not in groups")

	groups, err = f.trcN.VotingGroups()
	require.NoError(t, err)
	assert.Equal(t, []int{2}, groups.Members(2), "legacy voter is a group of one")
}

func TestPQVerificationRules(t *testing.T) {
	f := newPQFixture(t)
	full := cppki.WithSupportedAlgorithms(f.mldsaAndEC...)
	ecOnly := cppki.WithSupportedAlgorithms(f.ecdsaOnly...)

	t.Run("failed optional signature rejects if supported, skipped otherwise", func(t *testing.T) {
		s := pkitest.SignTRC(t, f.trcN2, f.regularVotersN2...)
		idx := signerInfoIndex(t, s, f.r1m.Cert)
		s.SignerInfos[idx].Signature = slices.Clone(s.SignerInfos[idx].Signature)
		s.SignerInfos[idx].Signature[10] ^= 0xff
		assert.Error(t, s.Verify(&f.trcN1, full))
		assert.NoError(t, s.Verify(&f.trcN1, ecOnly))
	})
	t.Run("failed required signature rejects", func(t *testing.T) {
		s := pkitest.SignTRC(t, f.trcN2, f.regularVotersN2...)
		idx := signerInfoIndex(t, s, f.r1.Cert)
		s.SignerInfos[idx].Signature = slices.Clone(s.SignerInfos[idx].Signature)
		s.SignerInfos[idx].Signature[10] ^= 0xff
		assert.Error(t, s.Verify(&f.trcN1, full))
		assert.Error(t, s.Verify(&f.trcN1, ecOnly))
	})
	t.Run("stripped group member rejects for every relying party", func(t *testing.T) {
		s := pkitest.SignTRC(t, f.trcN2, f.r1, f.r2, f.r2m)
		assert.ErrorContains(t, s.Verify(&f.trcN1, full), "missing signatures")
		assert.ErrorContains(t, s.Verify(&f.trcN1, ecOnly), "missing signatures")
	})
	t.Run("stripped member and its vote (VOTE-1)", func(t *testing.T) {
		trc := f.trcN2
		trc.Raw = nil
		trc.Votes = []int{2, 3, 8}
		s := pkitest.SignTRC(t, trc, f.r1, f.r2, f.r2m)
		assert.ErrorContains(t, s.Verify(&f.trcN1, ecOnly), "VOTE-1")
	})
	t.Run("one group is one vote (VOTE-2)", func(t *testing.T) {
		trc := f.trcN2
		trc.Raw = nil
		trc.Votes = []int{2, 7}
		s := pkitest.SignTRC(t, trc, f.r1, f.r1m)
		assert.ErrorContains(t, s.Verify(&f.trcN1, full), "smaller than quorum")
	})
	t.Run("missing required algorithm", func(t *testing.T) {
		trc := f.trcN2
		trc.Raw = nil
		trc.Votes = []int{0, 1, 5, 6}
		trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
			Required: []asn1.ObjectIdentifier{es384, mldsa65},
		}
		s := pkitest.SignTRC(t, trc, f.s1, f.s2, f.s1m, f.s2m)
		assert.NoError(t, s.Verify(&f.trcN1, full))
		assert.ErrorIs(t, s.Verify(&f.trcN1, ecOnly), cppki.ErrUnsupportedRequired)
	})
	t.Run("policy change in regular update", func(t *testing.T) {
		trc := f.trcN2
		trc.Raw = nil
		trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
			Required: []asn1.ObjectIdentifier{es384, mldsa65},
		}
		s := pkitest.SignTRC(t, trc, f.regularVotersN2...)
		assert.ErrorContains(t, s.Verify(&f.trcN1, full), "signature policy changed")
	})
	t.Run("suites change in regular update", func(t *testing.T) {
		trc := f.trcN2
		trc.Raw = nil
		trc.SignatureSuites = []cppki.SignatureSuite{{es384}}
		s := pkitest.SignTRC(t, trc, f.regularVotersN2...)
		assert.ErrorContains(t, s.Verify(&f.trcN1, full), "signature policy changed")
	})
	t.Run("signer info by unexpected signer", func(t *testing.T) {
		s := pkitest.SignTRC(t, f.trcN2, append(slices.Clone(f.regularVotersN2), f.s1)...)
		assert.ErrorContains(t, s.Verify(&f.trcN1, full), "unexpected signer")
	})
	t.Run("two signer infos by same signer", func(t *testing.T) {
		s := pkitest.SignTRC(t, f.trcN2, append(slices.Clone(f.regularVotersN2), f.r1)...)
		assert.ErrorContains(t, s.Verify(&f.trcN1, full), "several signatures")
	})
	t.Run("signer info algorithm differs from certificate (ALG-3)", func(t *testing.T) {
		s := pkitest.SignTRC(t, f.trcN2, f.regularVotersN2...)
		idx := signerInfoIndex(t, s, f.r1.Cert)
		s.SignerInfos[idx].SignatureAlgorithm.Algorithm = sigalg.ECDSAWithSHA512
		assert.ErrorContains(t, s.Verify(&f.trcN1, full), "does not match certificate")
	})
	t.Run("proof of possession uses the policy of the updated TRC", func(t *testing.T) {
		// The ML-DSA PoP signatures in N+1 are optional (N+1's policy) and
		// skipped by an ECDSA-only relying party, even though N has no
		// ML-DSA in its (default) policy.
		s := pkitest.SignTRC(t, f.trcN1, f.s1, f.s2, f.s1m, f.s2m, f.r1m, f.r2m)
		idx := signerInfoIndex(t, s, f.s1m.Cert)
		s.SignerInfos[idx].Signature = slices.Clone(s.SignerInfos[idx].Signature)
		s.SignerInfos[idx].Signature[0] ^= 0xff
		assert.NoError(t, s.Verify(&f.trcN, ecOnly))
		assert.Error(t, s.Verify(&f.trcN, full))
	})
	t.Run("missing proof of possession", func(t *testing.T) {
		s := pkitest.SignTRC(t, f.trcN1, f.s1, f.s2, f.s1m, f.s2m, f.r1m)
		assert.ErrorContains(t, s.Verify(&f.trcN, ecOnly), "missing signatures")
	})
	t.Run("base TRC with groups and policy", func(t *testing.T) {
		trc := f.trcN1
		trc.Raw = nil
		trc.ID = cppki.TRCID{ISD: 1, Base: 1, Serial: 1}
		trc.Votes = nil
		trc.GracePeriod = 0
		all := []pkitest.Cert{f.s1, f.s2, f.r1, f.r2, f.s1m, f.s2m, f.r1m, f.r2m}
		s := pkitest.SignTRC(t, trc, all...)
		assert.NoError(t, s.Verify(nil, full))
		assert.NoError(t, s.Verify(nil, ecOnly))
		s = pkitest.SignTRC(t, trc, all[:7]...)
		assert.ErrorContains(t, s.Verify(nil, ecOnly), "missing signatures")
	})
}

func TestPQPayloadRules(t *testing.T) {
	f := newPQFixture(t)
	v := f.validity
	base := func() cppki.TRC {
		trc := f.trcN1
		trc.Raw = nil
		return trc
	}
	related := func(c pkitest.Cert) pkitest.VotingOptions {
		return pkitest.VotingOptions{Related: c.Cert}
	}

	testCases := map[string]struct {
		modify func(trc *cppki.TRC)
		err    error
		msg    string
	}{
		"valid": {modify: func(*cppki.TRC) {}},
		"ALG-1 required empty": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
					Optional: []asn1.ObjectIdentifier{es384, mldsa65},
				}
			},
			err: cppki.ErrInvalidPolicy,
		},
		"ALG-1 duplicate across lists": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
					Required: []asn1.ObjectIdentifier{es384},
					Optional: []asn1.ObjectIdentifier{mldsa65, es384},
				}
			},
			err: cppki.ErrInvalidPolicy,
		},
		"ALG-1 duplicate in list": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
					Required: []asn1.ObjectIdentifier{es384, es384},
					Optional: []asn1.ObjectIdentifier{mldsa65},
				}
			},
			err: cppki.ErrInvalidPolicy,
		},
		"ALG-2 certificate algorithm not in policy": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
					Required: []asn1.ObjectIdentifier{es384},
					Optional: []asn1.ObjectIdentifier{sigalg.MLDSA87},
				}
			},
			err: cppki.ErrAlgorithmNotAllowed,
		},
		"GRP-1 no matching certificate": {
			modify: func(trc *cppki.TRC) {
				other := pkitest.Voting(t, cppki.Sensitive, es384, ia110, "other", v,
					pkitest.VotingOptions{})
				dangling := pkitest.Voting(t, cppki.Sensitive, mldsa65, ia110, "dangling", v,
					related(other))
				trc.Certificates = append(trc.Certificates, dangling.Cert)
			},
			err: cppki.ErrInvalidGroup, msg: "matches no certificate",
		},
		"GRP-1 points to other voting type": {
			modify: func(trc *cppki.TRC) {
				c := pkitest.Voting(t, cppki.Regular, mldsa65, ia110, "r3m", v, related(f.s1))
				trc.Certificates = append(trc.Certificates, c.Cert)
			},
			err: cppki.ErrInvalidGroup, msg: "other type",
		},
		"GRP-1 points to root": {
			modify: func(trc *cppki.TRC) {
				c := pkitest.Voting(t, cppki.Regular, mldsa65, ia110, "r3m", v, related(f.root))
				trc.Certificates = append(trc.Certificates, c.Cert)
			},
			err: cppki.ErrInvalidGroup, msg: "other type",
		},
		"GRP-2 anchor carries extension": {
			modify: func(trc *cppki.TRC) {
				c := pkitest.Voting(t, cppki.Sensitive, mldsa65, ia110, "s1mm", v,
					related(f.s1m))
				trc.Certificates = append(trc.Certificates, c.Cert)
			},
			err: cppki.ErrInvalidGroup, msg: "GRP-2",
		},
		"RelatedCertificate critical": {
			modify: func(trc *cppki.TRC) {
				ext := pkitest.RelatedCertificateExtension(t, f.r1.Cert)
				ext.Critical = true
				c := pkitest.Voting(t, cppki.Regular, mldsa65, ia110, "crit", v,
					pkitest.VotingOptions{Extensions: []pkix.Extension{ext}})
				trc.Certificates = append(trc.Certificates, c.Cert)
			},
			err: cppki.ErrInvalidGroup, msg: "critical",
		},
		"GRP-3 group without required algorithm": {
			modify: func(trc *cppki.TRC) {
				c := pkitest.Voting(t, cppki.Sensitive, mldsa65, ia110, "lonely", v,
					pkitest.VotingOptions{})
				trc.Certificates = append(trc.Certificates, c.Cert)
			},
			err: cppki.ErrInvalidGroup, msg: "GRP-3",
		},
		"quorum counts groups, not certificates": {
			modify: func(trc *cppki.TRC) { trc.Quorum = 3 },
			err:    cppki.ErrNotEnoughVoters,
		},
		"SUITE-1 suite algorithm not in policy": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureSuites = []cppki.SignatureSuite{{es384}, {sigalg.MLDSA87}}
			},
			err: cppki.ErrInvalidSuites, msg: "SUITE-1",
		},
		"SUITE-3 first suite with optional algorithm": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureSuites = []cppki.SignatureSuite{{es384, mldsa65}}
			},
			err: cppki.ErrInvalidSuites, msg: "SUITE-3",
		},
		"SUITE-5 every group covers every suite": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureSuites = []cppki.SignatureSuite{{es384}, {mldsa65}}
			},
		},
		"SUITE-5 group without suite": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureSuites = []cppki.SignatureSuite{{es384}, {mldsa65}}
				c := pkitest.Voting(t, cppki.Sensitive, es384, ia110, "ecdsa-only", v,
					pkitest.VotingOptions{})
				trc.Certificates = append(trc.Certificates, c.Cert)
			},
			err: cppki.ErrInvalidGroup, msg: "SUITE-5",
		},
		"SUITE-5 replaces GRP-3: optional-only group satisfies its suite": {
			// With suites {P-384 or ML-DSA-65}, a group of one ML-DSA
			// certificate satisfies SUITE-5, even though GRP-3 would
			// reject it. The first suite must still be required-only, so
			// this needs a policy where both are required.
			modify: func(trc *cppki.TRC) {
				trc.SignatureAlgorithms = &cppki.SignatureAlgorithmPolicy{
					Required: []asn1.ObjectIdentifier{es384, mldsa65},
				}
				trc.SignatureSuites = []cppki.SignatureSuite{{es384, mldsa65}}
				c := pkitest.Voting(t, cppki.Sensitive, mldsa65, ia110, "lonely", v,
					pkitest.VotingOptions{})
				trc.Certificates = append(trc.Certificates, c.Cert)
			},
		},
		"SUITE-7 no root for suite": {
			modify: func(trc *cppki.TRC) {
				trc.SignatureSuites = []cppki.SignatureSuite{{es384}, {mldsa65}}
				trc.Certificates = slices.DeleteFunc(slices.Clone(trc.Certificates),
					func(c *x509.Certificate) bool { return c.Equal(f.rootM.Cert) })
			},
			err: cppki.ErrMissingSuiteRoot,
		},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			trc := base()
			tc.modify(&trc)
			err := trc.Validate()
			if tc.err == nil {
				require.NoError(t, err)
				// Round trip through DER.
				raw, err := trc.Encode()
				require.NoError(t, err)
				dec, err := cppki.DecodeTRC(raw)
				require.NoError(t, err)
				assert.Equal(t, trc.SignatureAlgorithms, dec.SignatureAlgorithms)
				assert.Equal(t, trc.SignatureSuites, dec.SignatureSuites)
				return
			}
			assert.ErrorIs(t, err, tc.err)
			if tc.msg != "" {
				assert.ErrorContains(t, err, tc.msg)
			}
		})
	}
}

func TestPQSuitesDefault(t *testing.T) {
	f := newPQFixture(t)
	// SUITE-4: without the field, the required list is the only suite.
	assert.Equal(t, []cppki.SignatureSuite{{es384}}, f.trcN1.Suites())
	assert.Equal(t, []cppki.SignatureSuite{{sigalg.ECDSAWithSHA256, es384,
		sigalg.ECDSAWithSHA512}}, f.trcN.Suites())
	assert.False(t, f.trcN.HasAlgorithmPolicy())
	assert.True(t, f.trcN1.HasAlgorithmPolicy())
}

func TestPQOnlyECDSA(t *testing.T) {
	f := newPQFixture(t)
	// TRC N is the newest TRC whose certificates all use ECDSA.
	assert.True(t, f.trcN.OnlyECDSA())
	assert.False(t, f.trcN1.OnlyECDSA(), "TRC N+1 contains ML-DSA certificates")
	// The new fields alone do not change it: an ECDSA-only TRC with a
	// signatureAlgorithms field can still be verified by draft-15 parties.
	ecOnly := f.trcN
	ecOnly.SignatureAlgorithms = f.trcN1.SignatureAlgorithms
	assert.True(t, ecOnly.OnlyECDSA())
}

func TestPQASN1(t *testing.T) {
	f := newPQFixture(t)
	t.Run("localized description fields are preserved", func(t *testing.T) {
		trc := f.trcN1
		trc.Raw = nil
		lt, err := asn1.Marshal(struct {
			Language string `asn1:"printable"`
			Content  string `asn1:"utf8"`
		}{"de", "Beschreibung"})
		require.NoError(t, err)
		trc.LocalizedDescriptions = []asn1.RawValue{{FullBytes: lt}}
		trc.DescriptionLanguage = "en"
		raw, err := trc.Encode()
		require.NoError(t, err)
		dec, err := cppki.DecodeTRC(raw)
		require.NoError(t, err)
		assert.Equal(t, trc.SignatureAlgorithms, dec.SignatureAlgorithms)
		require.Len(t, dec.LocalizedDescriptions, 1)
		assert.Equal(t, lt, dec.LocalizedDescriptions[0].FullBytes)
		assert.Equal(t, "en", dec.DescriptionLanguage)
		raw2, err := dec.Encode()
		require.NoError(t, err)
		assert.Equal(t, raw, raw2)
	})
	t.Run("empty required list is rejected", func(t *testing.T) {
		raw := patchPolicy(t, f.trcN, []byte{0xa2, 0x04, 0x30, 0x02, 0x30, 0x00})
		_, err := cppki.DecodeTRC(raw)
		assert.ErrorIs(t, err, cppki.ErrInvalidPolicy)
	})
	t.Run("empty suite list is rejected", func(t *testing.T) {
		raw := patchPolicy(t, f.trcN, []byte{0xa3, 0x02, 0x30, 0x00})
		_, err := cppki.DecodeTRC(raw)
		assert.ErrorIs(t, err, cppki.ErrInvalidSuites)
	})
	t.Run("absent field decodes as nil", func(t *testing.T) {
		assert.Nil(t, f.trcN.SignatureAlgorithms)
		assert.Nil(t, f.trcN.SignatureSuites)
	})
}

// patchPolicy encodes the TRC without the policy and appends the raw element.
func patchPolicy(t *testing.T, trc cppki.TRC, elem []byte) []byte {
	t.Helper()
	trc.Raw = nil
	trc.SignatureAlgorithms = nil
	raw, err := trc.Encode()
	require.NoError(t, err)
	var seq asn1.RawValue
	_, err = asn1.Unmarshal(raw, &seq)
	require.NoError(t, err)
	seq.Bytes = append(slices.Clone(seq.Bytes), elem...)
	seq.FullBytes = nil
	out, err := asn1.Marshal(seq)
	require.NoError(t, err)
	return out
}

func signerInfoIndex(t *testing.T, s cppki.SignedTRC, c *x509.Certificate) int {
	t.Helper()
	for i, si := range s.SignerInfos {
		if found, err := si.FindCertificate([]*x509.Certificate{c}); err == nil && found == c {
			return i
		}
	}
	t.Fatalf("no signer info for %s", c.Subject.CommonName)
	return -1
}
