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

package signed

import (
	"crypto"
	"crypto/rand"
	"encoding/binary"
	"math"

	"github.com/scionproto/scion/pkg/private/serrors"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
)

// Additional signatures
//
// A SignedMessage can carry additional signatures with further algorithms in
// SignedMessage.additional_signatures. Each AdditionalSignature has its own
// header (algorithm SIGNATURE_ALGORITHM_OID, key ID, timestamp) and an empty
// body. Its signature input is
//
//	header_and_body || label || lp(part_1) || ... || lp(part_n)
//
// where lp(x) is the 4-byte big-endian length of x followed by x. The label
// separates the signature from every other input the same key may sign. Each
// message type defines its own label and parts; the helpers here are generic.

// LP returns the length-prefixed encoding of x: 4-byte big-endian length
// followed by x.
func LP(x []byte) []byte {
	out := make([]byte, 4+len(x))
	binary.BigEndian.PutUint32(out, uint32(len(x)))
	copy(out[4:], x)
	return out
}

// LabeledAssociatedData returns label || lp(parts[0]) || ... || lp(parts[n]).
func LabeledAssociatedData(label string, parts ...[]byte) []byte {
	n := len(label)
	for _, p := range parts {
		n += 4 + len(p)
	}
	out := make([]byte, 0, n)
	out = append(out, label...)
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}

// SignLabeled signs body like Sign, with label || lp(parts...) as associated
// data. The header's AssociatedDataLength is set by this function.
func SignLabeled(hdr Header, body []byte, signer crypto.Signer, label string,
	parts ...[]byte) (*cryptopb.SignedMessage, error) {

	ad := LabeledAssociatedData(label, parts...)
	if len(ad) > math.MaxInt32 {
		return nil, serrors.New("associated data too long")
	}
	hdr.AssociatedDataLength = len(ad)
	return Sign(hdr, body, signer, ad)
}

// VerifyLabeled verifies a message signed with SignLabeled.
func VerifyLabeled(msg *cryptopb.SignedMessage, key crypto.PublicKey, label string,
	parts ...[]byte) (*Message, error) {

	return Verify(msg, key, LabeledAssociatedData(label, parts...))
}

// SignAdditional creates an additional signature. The header must use
// SignatureAlgorithmOID and the OID of the signer's key. The header's
// AssociatedDataLength is set by this function, and the body is empty.
func SignAdditional(hdr Header, signer crypto.Signer, label string,
	parts ...[]byte) (*cryptopb.AdditionalSignature, error) {

	if signer == nil {
		return nil, serrors.New("signer must not be nil")
	}
	if hdr.SignatureAlgorithm != SignatureAlgorithmOID {
		return nil, serrors.New("additional signature must use SIGNATURE_ALGORITHM_OID")
	}
	if len(hdr.Metadata) != 0 {
		return nil, serrors.New("additional signature must not carry metadata")
	}
	ad := LabeledAssociatedData(label, parts...)
	if len(ad) > math.MaxInt32 {
		return nil, serrors.New("associated data too long")
	}
	hdr.AssociatedDataLength = len(ad)
	hdrAndBody, err := encodeHeaderAndBody(hdr, nil, signer.Public())
	if err != nil {
		return nil, err
	}
	input, hash, err := signatureInputForHeader(hdr, hdrAndBody, ad)
	if err != nil {
		return nil, err
	}
	sig, err := signer.Sign(rand.Reader, input, hash)
	if err != nil {
		return nil, err
	}
	return &cryptopb.AdditionalSignature{HeaderAndBody: hdrAndBody, Signature: sig}, nil
}

// VerifyAdditional verifies the additional signature with the key. The
// header must use SignatureAlgorithmOID with the OID that belongs to the key,
// and the body must be empty.
func VerifyAdditional(sig *cryptopb.AdditionalSignature, key crypto.PublicKey, label string,
	parts ...[]byte) (*Header, error) {

	if key == nil {
		return nil, serrors.New("public key must not be nil")
	}
	hdr, err := ExtractAdditionalHeader(sig)
	if err != nil {
		return nil, err
	}
	ad := LabeledAssociatedData(label, parts...)
	if hdr.AssociatedDataLength != len(ad) {
		return nil, serrors.New("header specifies a different associated data length",
			"expected", hdr.AssociatedDataLength, "actual", len(ad))
	}
	if err := verifySignature(*hdr, key, sig.HeaderAndBody, sig.Signature, ad); err != nil {
		return nil, err
	}
	return hdr, nil
}

// ExtractAdditionalHeader extracts the header of an additional signature
// without verification. It checks that the algorithm is
// SIGNATURE_ALGORITHM_OID with an OID, and that the body and the metadata
// are empty.
func ExtractAdditionalHeader(sig *cryptopb.AdditionalSignature) (*Header, error) {
	if sig == nil {
		return nil, serrors.New("nil additional signature")
	}
	hdr, body, err := extractHeaderAndBody(&cryptopb.SignedMessage{
		HeaderAndBody: sig.HeaderAndBody,
	})
	if err != nil {
		return nil, err
	}
	if len(body) != 0 {
		return nil, serrors.New("additional signature with non-empty body")
	}
	if hdr.SignatureAlgorithm != SignatureAlgorithmOID || len(hdr.SignatureAlgorithmOID) == 0 {
		return nil, serrors.New("additional signature must use SIGNATURE_ALGORITHM_OID")
	}
	if len(hdr.Metadata) != 0 {
		return nil, serrors.New("additional signature with non-empty metadata")
	}
	return hdr, nil
}
