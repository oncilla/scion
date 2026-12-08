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
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
	"github.com/scionproto/scion/scion-pki/certs"
	"github.com/scionproto/scion/scion-pki/conf"
	"github.com/scionproto/scion/scion-pki/key"
	"github.com/scionproto/scion/scion-pki/trcs"
)

type pqCert struct {
	cert *x509.Certificate
	key  crypto.Signer
	file string
}

func pqCreate(t *testing.T, dir string, typ cppki.CertType, curve, cn string,
	opts ...certs.Option) pqCert {

	t.Helper()
	k, err := key.GeneratePrivateKey(curve)
	require.NoError(t, err)
	now := time.Now()
	raw, err := certs.CreateCertificate(certs.CertParams{
		Type: typ,
		Subject: pkix.Name{CommonName: cn, ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: cppki.OIDNameIA, Value: "1-ff00:0:110"},
		}},
		PubKey:    k.Public(),
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(365 * 24 * time.Hour),
		CAKey:     k,
	}, opts...)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(raw)
	require.NoError(t, err)
	file := filepath.Join(dir, strings.ReplaceAll(cn, " ", "_")+".crt")
	require.NoError(t, os.WriteFile(file,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), 0o644))
	return pqCert{cert: c, key: k, file: file}
}

func pqTemplate(t *testing.T, dir, name, body string, files ...pqCert) conf.TRC {
	t.Helper()
	var names []string
	for _, f := range files {
		names = append(names, fmt.Sprintf("%q", filepath.Base(f.file)))
	}
	// Top-level keys go before the [signature_algorithms] table.
	content := fmt.Sprintf("cert_files = [%s]\n%s\n", strings.Join(names, ", "), body)
	content += fmt.Sprintf("[validity]\nnot_before = %d\nvalidity = \"365d\"\n",
		time.Now().Add(-time.Minute).Unix())
	file := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(file, []byte(content), 0o644))
	cfg, err := conf.LoadTRC(file)
	require.NoError(t, err)
	return cfg
}

func pqSign(t *testing.T, pld *cppki.TRC, signers ...pqCert) cppki.SignedTRC {
	t.Helper()
	raw, err := pld.Encode()
	require.NoError(t, err)
	parts := map[string]cppki.SignedTRC{}
	for i, s := range signers {
		signed, err := trcs.SignPayload(raw, s.key, s.cert)
		require.NoError(t, err)
		dec, err := cppki.DecodeSignedTRC(signed)
		require.NoError(t, err)
		parts[fmt.Sprint(i)] = dec
	}
	combined, err := trcs.CombineSignedPayloads(parts)
	require.NoError(t, err)
	trc, err := cppki.DecodeSignedTRC(combined)
	require.NoError(t, err)
	return trc
}

// TestPQMigrationTooling creates TRC N (ECDSA) and TRC N+1 with an ML-DSA
// policy, signature suites, voting groups (--related) and an ML-DSA root,
// using the scion-pki library functions behind the CLI.
func TestPQMigrationTooling(t *testing.T) {
	dir := t.TempDir()
	s := pqCreate(t, dir, cppki.Sensitive, "P-384", "sensitive")
	r := pqCreate(t, dir, cppki.Regular, "P-384", "regular")
	root := pqCreate(t, dir, cppki.Root, "P-384", "root")
	base := `isd = 1
description = "N"
serial_version = 1
base_version = 1
voting_quorum = 1
core_ases = ["ff00:0:110"]
authoritative_ases = ["ff00:0:110"]`
	cfgN := pqTemplate(t, dir, "n.toml", base, s, r, root)
	pldN, err := trcs.CreatePayload(cfgN, nil)
	require.NoError(t, err)
	assert.False(t, pldN.HasAlgorithmPolicy())
	trcN := pqSign(t, pldN, s, r)
	require.NoError(t, trcN.Verify(nil))

	spq := pqCreate(t, dir, cppki.Sensitive, "ML-DSA-65", "sensitive pq",
		certs.WithRelatedCertificate(s.cert))
	rpq := pqCreate(t, dir, cppki.Regular, "ML-DSA-65", "regular pq",
		certs.WithRelatedCertificate(r.cert))
	rootpq := pqCreate(t, dir, cppki.Root, "ML-DSA-65", "root pq")
	_, ok := findExt(spq.cert, cppki.OIDExtensionRelatedCertificate)
	assert.True(t, ok, "RelatedCertificate extension")

	update := `isd = 1
description = "N+1"
serial_version = 2
base_version = 1
voting_quorum = 1
grace_period = "24h"
votes = [0]
core_ases = ["ff00:0:110"]
authoritative_ases = ["ff00:0:110"]
signature_suites = [["ecdsa-with-SHA384"], ["ML-DSA-65"]]
[signature_algorithms]
required = ["ecdsa-with-SHA384"]
optional = ["ML-DSA-65"]`
	cfgN1 := pqTemplate(t, dir, "n1.toml", update, s, r, root, spq, rpq, rootpq)
	pldN1, err := trcs.CreatePayload(cfgN1, &trcN.TRC)
	require.NoError(t, err)
	require.True(t, pldN1.HasAlgorithmPolicy())
	assert.Equal(t, []asn1.ObjectIdentifier{sigalg.ECDSAWithSHA384},
		pldN1.SignatureAlgorithms.Required)
	assert.Equal(t, []cppki.SignatureSuite{{sigalg.ECDSAWithSHA384}, {sigalg.MLDSA65}},
		pldN1.SignatureSuites)
	_, err = pldN1.ValidateUpdate(&trcN.TRC)
	require.NoError(t, err)

	// Vote by N's sensitive certificate, proof of possession by the new ones.
	trcN1 := pqSign(t, pldN1, s, spq, rpq)
	require.NoError(t, trcN1.Verify(&trcN.TRC))
	// Missing proof of possession of the ML-DSA regular certificate.
	noPoP := pqSign(t, pldN1, s, spq)
	assert.Error(t, noPoP.Verify(&trcN.TRC))

	t.Run("ML-DSA certificate without policy (ALG-2)", func(t *testing.T) {
		cfg := pqTemplate(t, dir, "bad.toml", strings.Replace(update,
			`signature_suites = [["ecdsa-with-SHA384"], ["ML-DSA-65"]]
[signature_algorithms]
required = ["ecdsa-with-SHA384"]
optional = ["ML-DSA-65"]`, "", 1), s, r, root, spq, rpq, rootpq)
		_, err := trcs.CreatePayload(cfg, &trcN.TRC)
		assert.ErrorIs(t, err, cppki.ErrAlgorithmNotAllowed)
	})
	t.Run("group without required algorithm (SUITE-5)", func(t *testing.T) {
		orphan := pqCreate(t, dir, cppki.Regular, "ML-DSA-65", "orphan pq")
		cfg := pqTemplate(t, dir, "bad2.toml", update, s, r, root, spq, orphan, rootpq)
		_, err := trcs.CreatePayload(cfg, &trcN.TRC)
		assert.ErrorIs(t, err, cppki.ErrInvalidGroup)
	})
	t.Run("unknown algorithm name", func(t *testing.T) {
		file := filepath.Join(dir, "bad3.toml")
		require.NoError(t, os.WriteFile(file, []byte("cert_files = [\"sensitive.crt\"]\n"+
			strings.Replace(update, `optional = ["ML-DSA-65"]`, `optional = ["ML-DSA-66"]`, 1)+
			"\n[validity]\nnot_before = 1\nvalidity = \"1d\"\n"), 0o644))
		cfg, err := conf.LoadTRC(file)
		require.NoError(t, err)
		_, err = cfg.Policy()
		assert.Error(t, err)
	})
}

func findExt(c *x509.Certificate, oid asn1.ObjectIdentifier) (pkix.Extension, bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return e, true
		}
	}
	return pkix.Extension{}, false
}
