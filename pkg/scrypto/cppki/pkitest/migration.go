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

package pkitest

import (
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

// MigrationOptions configures NewMigration.
type MigrationOptions struct {
	// Core is the core AS that holds the voting and root certificates.
	Core addr.IA
	// CertValidity is the validity of all certificates.
	CertValidity cppki.Validity
	// TRCNValidity is the validity of TRC N.
	TRCNValidity cppki.Validity
	// NextValidity is the validity of TRC N+1 and N+2.
	NextValidity cppki.Validity
	// GracePeriod of TRC N+1 and N+2.
	GracePeriod time.Duration
	// Suites, if set, is the signatureSuites field of TRC N+1 and N+2.
	Suites []cppki.SignatureSuite
	// DropNRoots removes the roots of TRC N from TRC N+1 and N+2 (violating
	// the freeze).
	DropNRoots bool
	// ECDSA is the ECDSA algorithm of all ECDSA keys (default P-384).
	ECDSA asn1.ObjectIdentifier
	// PQ is the post-quantum algorithm (default ML-DSA-65).
	PQ asn1.ObjectIdentifier
}

// Migration holds the PKI of an ISD that goes through the migration of the
// TRC proposal:
//
//	TRC N   (serial 1, base): no policy, ECDSA only.
//	TRC N+1 (serial 2): sensitive update, required={ECDSA}, optional={PQ},
//	        an ML-DSA voting certificate per voter pointing to its ECDSA
//	        certificate, and an ML-DSA root. TRC N's root stays (freeze).
//	TRC N+2 (serial 3): regular update voted by the regular groups.
//
// CA is an ECDSA CA under the ECDSA root, CAPQ a post-quantum CA under the
// post-quantum root.
type Migration struct {
	Opts                   MigrationOptions
	S1, S2, R1, R2, Root   Cert
	S1PQ, S2PQ, R1PQ, R2PQ Cert
	RootPQ                 Cert
	CA, CAPQ               Cert
	TRCN, TRCN1, TRCN2     cppki.SignedTRC
	RootN1                 Cert // replacement root if DropNRoots
	PolicyN1               cppki.SignatureAlgorithmPolicy
	LegacyUpdate           cppki.SignedTRC // serial 2 without policy, for ISDs that never adopt
	// ECDSAOnlyUpdate is serial 2 with TRC N's certificates and the policy of
	// N+1 (required={ECDSA}, optional={PQ}), but no post-quantum
	// certificate. Draft-15 relying parties can verify it.
	ECDSAOnlyUpdate          cppki.SignedTRC
	VotersN1, RegularVotesN2 []Cert
}

// NewMigration creates the PKI.
func NewMigration(t TB, opts MigrationOptions) *Migration {
	t.Helper()
	now := time.Now()
	if opts.Core.IsZero() {
		opts.Core = addr.MustParseIA("1-ff00:0:110")
	}
	if opts.CertValidity.IsZero() {
		opts.CertValidity = Validity(now.Add(-72*time.Hour), 2*365*24*time.Hour)
	}
	if opts.TRCNValidity.IsZero() {
		opts.TRCNValidity = Validity(now.Add(-48*time.Hour), 365*24*time.Hour)
	}
	if opts.NextValidity.IsZero() {
		opts.NextValidity = Validity(now.Add(-24*time.Hour), 365*24*time.Hour)
	}
	if opts.ECDSA == nil {
		opts.ECDSA = sigalg.ECDSAWithSHA384
	}
	if opts.PQ == nil {
		opts.PQ = sigalg.MLDSA65
	}
	ia, v := opts.Core, opts.CertValidity
	ec, pq := opts.ECDSA, opts.PQ
	m := &Migration{Opts: opts}
	none := VotingOptions{}
	m.S1 = Voting(t, cppki.Sensitive, ec, ia, "sensitive-1", v, none)
	m.S2 = Voting(t, cppki.Sensitive, ec, ia, "sensitive-2", v, none)
	m.R1 = Voting(t, cppki.Regular, ec, ia, "regular-1", v, none)
	m.R2 = Voting(t, cppki.Regular, ec, ia, "regular-2", v, none)
	m.Root = Root(t, ec, ia, "root", v)
	m.S1PQ = Voting(t, cppki.Sensitive, pq, ia, "sensitive-1-pq", v,
		VotingOptions{Related: m.S1.Cert})
	m.S2PQ = Voting(t, cppki.Sensitive, pq, ia, "sensitive-2-pq", v,
		VotingOptions{Related: m.S2.Cert})
	m.R1PQ = Voting(t, cppki.Regular, pq, ia, "regular-1-pq", v,
		VotingOptions{Related: m.R1.Cert})
	m.R2PQ = Voting(t, cppki.Regular, pq, ia, "regular-2-pq", v,
		VotingOptions{Related: m.R2.Cert})
	m.RootPQ = Root(t, pq, ia, "root-pq", v)
	m.CA = CA(t, ec, ia, "ca", m.Root, v)
	m.CAPQ = CA(t, pq, ia, "ca-pq", m.RootPQ, v)

	core := []addr.AS{ia.AS()}
	trcN := cppki.TRC{
		Version:           1,
		ID:                cppki.TRCID{ISD: ia.ISD(), Base: 1, Serial: 1},
		Validity:          opts.TRCNValidity,
		Quorum:            2,
		CoreASes:          core,
		AuthoritativeASes: core,
		Description:       "TRC N",
		Certificates:      Certs(m.S1, m.S2, m.R1, m.R2, m.Root),
	}
	m.TRCN = SignTRC(t, trcN, m.S1, m.S2, m.R1, m.R2)

	m.PolicyN1 = cppki.SignatureAlgorithmPolicy{
		Required: []asn1.ObjectIdentifier{ec},
		Optional: []asn1.ObjectIdentifier{pq},
	}
	ecRoot := m.Root
	if opts.DropNRoots {
		m.RootN1 = Root(t, ec, ia, "root-renewed", v)
		ecRoot = m.RootN1
	}
	trcN1 := cppki.TRC{
		Version:           1,
		ID:                cppki.TRCID{ISD: ia.ISD(), Base: 1, Serial: 2},
		Validity:          opts.NextValidity,
		GracePeriod:       opts.GracePeriod,
		Votes:             []int{0, 1},
		Quorum:            2,
		CoreASes:          core,
		AuthoritativeASes: core,
		Description:       "TRC N+1",
		Certificates: Certs(m.S1, m.S2, m.R1, m.R2, ecRoot,
			m.S1PQ, m.S2PQ, m.R1PQ, m.R2PQ, m.RootPQ),
		SignatureAlgorithms: &m.PolicyN1,
		SignatureSuites:     opts.Suites,
	}
	m.VotersN1 = []Cert{m.S1, m.S2, m.S1PQ, m.S2PQ, m.R1PQ, m.R2PQ}
	m.TRCN1 = SignTRC(t, trcN1, m.VotersN1...)

	trcN2 := m.TRCN1.TRC
	trcN2.Raw = nil
	trcN2.ID.Serial = 3
	trcN2.Description = "TRC N+2"
	trcN2.Votes = []int{2, 3, 7, 8}
	m.RegularVotesN2 = []Cert{m.R1, m.R2, m.R1PQ, m.R2PQ}
	m.TRCN2 = SignTRC(t, trcN2, m.RegularVotesN2...)

	legacy := m.TRCN.TRC
	legacy.Raw = nil
	legacy.ID.Serial = 2
	legacy.Validity = opts.NextValidity
	legacy.GracePeriod = opts.GracePeriod
	legacy.Votes = []int{2, 3}
	legacy.Description = "TRC N+1 (legacy)"
	m.LegacyUpdate = SignTRC(t, legacy, m.R1, m.R2)

	ecOnly := trcN
	ecOnly.Raw = nil
	ecOnly.ID.Serial = 2
	ecOnly.Validity = opts.NextValidity
	ecOnly.GracePeriod = opts.GracePeriod
	ecOnly.Votes = []int{0, 1}
	ecOnly.Description = "TRC N+1 (ECDSA only)"
	ecOnly.SignatureAlgorithms = &m.PolicyN1
	m.ECDSAOnlyUpdate = SignTRC(t, ecOnly, m.S1, m.S2)
	return m
}

// IssueAS issues an AS certificate for the AS with the given algorithm. ECDSA
// keys are issued by CA, post-quantum keys by CAPQ, so that every chain stays
// inside one suite. The returned chain is [AS, CA].
func (m *Migration) IssueAS(t TB, ia addr.IA,
	algo asn1.ObjectIdentifier) (Cert, []*x509.Certificate) {

	t.Helper()
	ca := m.CA
	if sigalg.FamilyOf(algo) == sigalg.FamilyMLDSA {
		ca = m.CAPQ
	}
	as := AS(t, algo, ia, fmt.Sprintf("%s %s", ia, sigalg.Name(algo)), ca, m.Opts.CertValidity)
	return as, []*x509.Certificate{as.Cert, ca.Cert}
}

// IssueASFrom issues an AS certificate from the given CA, e.g., to create
// mixed chains.
func (m *Migration) IssueASFrom(t TB, ia addr.IA, algo asn1.ObjectIdentifier,
	ca Cert) (Cert, []*x509.Certificate) {

	t.Helper()
	as := AS(t, algo, ia, fmt.Sprintf("%s %s mixed", ia, sigalg.Name(algo)), ca,
		m.Opts.CertValidity)
	return as, []*x509.Certificate{as.Cert, ca.Cert}
}
