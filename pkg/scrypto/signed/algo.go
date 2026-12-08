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

package signed

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/asn1"
	"fmt"

	"github.com/scionproto/scion/pkg/private/serrors"
	pbcrypto "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

// List of supported signature algorithms
const (
	UnknownSignatureAlgorithm SignatureAlgorithm = iota
	ECDSAWithSHA256
	ECDSAWithSHA384
	ECDSAWithSHA512
	// SignatureAlgorithmOID indicates that the algorithm is identified by
	// the OID in the header (Header.SignatureAlgorithmOID).
	SignatureAlgorithmOID
)

type SignatureAlgorithm int

// SelectSignatureAlgorithm selects the signature algorithm based on the public
// key algorithm. For ECDSA keys, the legacy enum value is returned. For all
// other keys, SignatureAlgorithmOID is returned, and the OID is the one
// returned by sigalg.ForPublicKey.
func SelectSignatureAlgorithm(pub crypto.PublicKey) (SignatureAlgorithm, error) {
	switch p := pub.(type) {
	case *mldsa.PublicKey:
		if _, err := sigalg.ForPublicKey(p); err != nil {
			return 0, err
		}
		return SignatureAlgorithmOID, nil
	case *ecdsa.PublicKey:
		switch p.Curve {
		case elliptic.P256():
			return ECDSAWithSHA256, nil
		case elliptic.P384():
			return ECDSAWithSHA384, nil
		case elliptic.P521():
			return ECDSAWithSHA512, nil
		default:
			return 0, serrors.New("ecdsa: unsupported curve", "curve", p.Curve)
		}
	default:
		return 0, serrors.New("unsupported public key algorithm", "type", fmt.Sprintf("%T", pub))
	}
}

func signatureAlgorithmFromPB(a pbcrypto.SignatureAlgorithm) SignatureAlgorithm {
	switch a {
	case pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256:
		return ECDSAWithSHA256
	case pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384:
		return ECDSAWithSHA384
	case pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA512:
		return ECDSAWithSHA512
	case pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_OID:
		return SignatureAlgorithmOID
	default:
		return UnknownSignatureAlgorithm
	}
}

func (a SignatureAlgorithm) toPB() pbcrypto.SignatureAlgorithm {
	switch a {
	case ECDSAWithSHA256:
		return pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA256
	case ECDSAWithSHA384:
		return pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA384
	case ECDSAWithSHA512:
		return pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_ECDSA_WITH_SHA512
	case SignatureAlgorithmOID:
		return pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_OID
	default:
		return pbcrypto.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED
	}
}

const (
	unknownPublicKeyAlgorithm publicKeyAlgorithm = iota //nolint:golint,deadcode,varcheck
	pkECDSA
)

type publicKeyAlgorithm int

var signatureAlgorithmDetails = map[SignatureAlgorithm]struct {
	name       string
	pubKeyAlgo publicKeyAlgorithm
	hash       crypto.Hash
}{
	ECDSAWithSHA256: {name: "ECDSA-SHA256", pubKeyAlgo: pkECDSA, hash: crypto.SHA256},
	ECDSAWithSHA384: {name: "ECDSA-SHA384", pubKeyAlgo: pkECDSA, hash: crypto.SHA384},
	ECDSAWithSHA512: {name: "ECDSA-SHA512", pubKeyAlgo: pkECDSA, hash: crypto.SHA512},
}

// legacyOIDs maps the legacy enum values to the algorithm OIDs.
var legacyOIDs = map[SignatureAlgorithm]asn1.ObjectIdentifier{
	ECDSAWithSHA256: sigalg.ECDSAWithSHA256,
	ECDSAWithSHA384: sigalg.ECDSAWithSHA384,
	ECDSAWithSHA512: sigalg.ECDSAWithSHA512,
}

// AlgorithmOID returns the signature algorithm OID the header specifies.
// Unknown and unspecified enum values are rejected, never treated as ECDSA.
// For SignatureAlgorithmOID, the OID must be set; for the legacy enum values,
// it must not be set.
func (h Header) AlgorithmOID() (asn1.ObjectIdentifier, error) {
	if h.SignatureAlgorithm == SignatureAlgorithmOID {
		if len(h.SignatureAlgorithmOID) == 0 {
			return nil, serrors.New("signature algorithm OID missing")
		}
		return h.SignatureAlgorithmOID, nil
	}
	oid, ok := legacyOIDs[h.SignatureAlgorithm]
	if !ok {
		return nil, serrors.New("unknown signature algorithm",
			"signature_algorithm", h.SignatureAlgorithm)
	}
	if len(h.SignatureAlgorithmOID) != 0 {
		return nil, serrors.New("signature algorithm OID set for legacy algorithm",
			"signature_algorithm", h.SignatureAlgorithm)
	}
	return oid, nil
}

func (a SignatureAlgorithm) String() string {
	if a == SignatureAlgorithmOID {
		return "OID"
	}
	return signatureAlgorithmDetails[a].name
}
