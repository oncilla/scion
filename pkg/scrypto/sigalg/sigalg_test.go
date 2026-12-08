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

package sigalg_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/asn1"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

func keys(t *testing.T) map[string]crypto.Signer {
	t.Helper()
	gen := func(k crypto.Signer, err error) crypto.Signer {
		require.NoError(t, err)
		return k
	}
	return map[string]crypto.Signer{
		"ecdsa-with-SHA256": gen(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)),
		"ecdsa-with-SHA384": gen(ecdsa.GenerateKey(elliptic.P384(), rand.Reader)),
		"ecdsa-with-SHA512": gen(ecdsa.GenerateKey(elliptic.P521(), rand.Reader)),
		"id-ml-dsa-44":      gen(mldsa.GenerateKey(mldsa.MLDSA44())),
		"id-ml-dsa-65":      gen(mldsa.GenerateKey(mldsa.MLDSA65())),
		"id-ml-dsa-87":      gen(mldsa.GenerateKey(mldsa.MLDSA87())),
	}
}

func TestSignVerify(t *testing.T) {
	ks := keys(t)
	msg := []byte("message")
	for name, k := range ks {
		t.Run(name, func(t *testing.T) {
			oid, err := sigalg.ForPublicKey(k.Public())
			require.NoError(t, err)
			assert.Equal(t, name, sigalg.Name(oid))
			sig, err := sigalg.Sign(oid, k, rand.Reader, msg)
			require.NoError(t, err)
			assert.NoError(t, sigalg.Verify(oid, k.Public(), msg, sig))
			assert.Error(t, sigalg.Verify(oid, k.Public(), []byte("other"), sig))
			// Every other algorithm is refused for this key.
			for other, ok := range ks {
				if other == name {
					continue
				}
				o, err := sigalg.ForPublicKey(ok.Public())
				require.NoError(t, err)
				assert.Error(t, sigalg.Verify(o, k.Public(), msg, sig), other)
				_, err = sigalg.Sign(o, k, rand.Reader, msg)
				assert.Error(t, err, other)
			}
		})
	}
}

func TestParse(t *testing.T) {
	for in, want := range map[string]asn1.ObjectIdentifier{
		"ecdsa-with-SHA384":          sigalg.ECDSAWithSHA384,
		"ECDSA-WITH-sha384":          sigalg.ECDSAWithSHA384,
		"id-ml-dsa-65":               sigalg.MLDSA65,
		"ML-DSA-65":                  sigalg.MLDSA65,
		"2.16.840.1.101.3.4.3.19":    sigalg.MLDSA87,
		"1.3.6.1.4.1.55324.99.1.2.3": {1, 3, 6, 1, 4, 1, 55324, 99, 1, 2, 3},
	} {
		got, err := sigalg.Parse(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, in := range []string{"", "ml-dsa", "1", "1.-2", "a.b"} {
		_, err := sigalg.Parse(in)
		assert.Error(t, err, in)
	}
}

func TestMarshalUnmarshal(t *testing.T) {
	for _, oid := range sigalg.Implemented() {
		raw, err := sigalg.Marshal(oid)
		require.NoError(t, err)
		got, err := sigalg.Unmarshal(raw)
		require.NoError(t, err)
		assert.Equal(t, oid, got)
	}
	_, err := sigalg.Unmarshal(append(mustMarshal(t, sigalg.MLDSA65), 0))
	assert.Error(t, err, "trailing data")
}

func mustMarshal(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	raw, err := sigalg.Marshal(oid)
	require.NoError(t, err)
	return raw
}
