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
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/scionproto/scion/pkg/private/serrors"
	cryptopb "github.com/scionproto/scion/pkg/proto/crypto"
	"github.com/scionproto/scion/pkg/scrypto/sigalg"
)

// Header represents the signed message header.
type Header struct {
	// SignatureAlgorithm indicates the signature algorithm.
	SignatureAlgorithm SignatureAlgorithm
	// VerificationKeyID is the optional identifier for the verification key.
	VerificationKeyID []byte
	// Timestamp is the optional signature creation time.
	Timestamp time.Time
	// Metadata is optional arbitrary data that is covered by the signature.
	Metadata []byte
	// AssociatedDataLength is the length of associated data that is covered
	// by the signature, but is not included in the header and body.
	AssociatedDataLength int
	// SignatureAlgorithmOID identifies the algorithm if SignatureAlgorithm is
	// SignatureAlgorithmOID. It must be empty otherwise.
	SignatureAlgorithmOID asn1.ObjectIdentifier
}

// Message represents the signed message.
type Message struct {
	Header Header
	Body   []byte
}

// Sign creates a signed message. The associated data is not included in the
// header or body.
func Sign(hdr Header, body []byte, signer crypto.Signer,
	associatedData ...[]byte,
) (*cryptopb.SignedMessage, error) {
	if signer == nil {
		return nil, serrors.New("singer must not be nil")
	}
	if l := associatedDataLen(associatedData...); l != hdr.AssociatedDataLength {
		return nil, serrors.New("header specifies a different associated data length",
			"expected", hdr.AssociatedDataLength, "actual", l)
	}
	rawHdrAndBody, err := encodeHeaderAndBody(hdr, body, signer.Public())
	if err != nil {
		return nil, err
	}
	input, hash, err := signatureInputForHeader(hdr, rawHdrAndBody, associatedData...)
	if err != nil {
		return nil, err
	}
	signature, err := signer.Sign(rand.Reader, input, hash)
	if err != nil {
		return nil, err
	}
	return &cryptopb.SignedMessage{
		HeaderAndBody: rawHdrAndBody,
		Signature:     signature,
	}, nil
}

// EncodeHeaderAndBody returns the encoded HeaderAndBody as Sign creates it.
// This allows callers to know the header_and_body before the signature is
// created. The header algorithm is checked against the public key.
func EncodeHeaderAndBody(hdr Header, body []byte, pub crypto.PublicKey) ([]byte, error) {
	return encodeHeaderAndBody(hdr, body, pub)
}

// encodeHeaderAndBody checks that the header algorithm matches the key, and
// returns the encoded HeaderAndBody.
func encodeHeaderAndBody(hdr Header, body []byte, pub crypto.PublicKey) ([]byte, error) {
	var rawOID []byte
	if hdr.SignatureAlgorithm == SignatureAlgorithmOID {
		if err := checkKeyMatches(hdr, pub); err != nil {
			return nil, err
		}
		var err error
		if rawOID, err = sigalg.Marshal(hdr.SignatureAlgorithmOID); err != nil {
			return nil, err
		}
	} else {
		if len(hdr.SignatureAlgorithmOID) != 0 {
			return nil, serrors.New("signature algorithm OID set for legacy algorithm")
		}
		// Legacy enum values keep the draft-15 check: the key must be of
		// the algorithm family; curve and hash are not bound.
		if err := checkPubKeyAlgo(hdr.SignatureAlgorithm, pub); err != nil {
			return nil, err
		}
	}
	var ts *timestamppb.Timestamp
	if !hdr.Timestamp.IsZero() {
		ts = timestamppb.New(hdr.Timestamp)
	}

	inputHdr := &cryptopb.Header{
		SignatureAlgorithm:    hdr.SignatureAlgorithm.toPB(),
		Metadata:              hdr.Metadata,
		VerificationKeyId:     hdr.VerificationKeyID,
		Timestamp:             ts,
		AssociatedDataLength:  int32(hdr.AssociatedDataLength),
		SignatureAlgorithmOid: rawOID,
	}
	rawHdr, err := proto.Marshal(inputHdr)
	if err != nil {
		return nil, serrors.Wrap("packing header", err)
	}
	hdrAndBody := &cryptopb.HeaderAndBody{
		Header: rawHdr,
		Body:   body,
	}
	rawHdrAndBody, err := proto.Marshal(hdrAndBody)
	if err != nil {
		return nil, serrors.Wrap("packing signature input", err)
	}
	return rawHdrAndBody, nil
}

// signatureInputForHeader computes the input that is passed to the
// crypto.Signer, i.e., the digest for pre-hash algorithms and the full
// message otherwise.
func signatureInputForHeader(hdr Header, hdrAndBody []byte,
	associatedData ...[]byte) ([]byte, crypto.Hash, error) {

	if hdr.SignatureAlgorithm != SignatureAlgorithmOID {
		input, hash := computeSignatureInput(hdr.SignatureAlgorithm, hdrAndBody,
			associatedData...)
		return input, hash, nil
	}
	hash, err := sigalg.Hash(hdr.SignatureAlgorithmOID)
	if err != nil {
		return nil, 0, err
	}
	input, _ := computeSignatureInputHash(hash, hdrAndBody, associatedData...)
	return input, hash, nil
}

// checkKeyMatches checks that the algorithm in the header is the one that
// belongs to the key.
func checkKeyMatches(hdr Header, pub crypto.PublicKey) error {
	want, err := hdr.AlgorithmOID()
	if err != nil {
		return err
	}
	keyAlgo, err := sigalg.ForPublicKey(pub)
	if err != nil {
		return err
	}
	if !keyAlgo.Equal(want) {
		return serrors.New("signature algorithm does not match key",
			"signature_algorithm", sigalg.Name(want), "key_algorithm", sigalg.Name(keyAlgo))
	}
	return nil
}

// Verify verifies the signed message.
func Verify(signed *cryptopb.SignedMessage, key crypto.PublicKey,
	associatedData ...[]byte,
) (*Message, error) {
	if key == nil {
		return nil, serrors.New("public key must not be nil")
	}
	hdr, body, err := extractHeaderAndBody(signed)
	if err != nil {
		return nil, serrors.Wrap("extracting header", err)
	}
	if l := associatedDataLen(associatedData...); l != hdr.AssociatedDataLength {
		return nil, serrors.New("header specifies a different associated data length",
			"expected", hdr.AssociatedDataLength, "actual", l)
	}
	if err := verifySignature(*hdr, key, signed.HeaderAndBody, signed.Signature,
		associatedData...); err != nil {
		return nil, err
	}
	return &Message{
		Header: *hdr,
		Body:   body,
	}, nil
}

// verifySignature verifies the signature with the algorithm from the header.
// The header algorithm must be the one that belongs to the key. Verification
// is delegated to crypto/x509 (see sigalg.Verify).
func verifySignature(hdr Header, key crypto.PublicKey, hdrAndBody, signature []byte,
	associatedData ...[]byte) error {

	oid, err := hdr.AlgorithmOID()
	if err != nil {
		return err
	}
	msg, _ := computeSignatureInputHash(0, hdrAndBody, associatedData...)
	if hdr.SignatureAlgorithm != SignatureAlgorithmOID {
		// Legacy enum value: draft-15 behavior, the key must be of the
		// algorithm family (ECDSA); curve and hash are not bound.
		if err := checkPubKeyAlgo(hdr.SignatureAlgorithm, key); err != nil {
			return err
		}
		algo, _ := sigalg.ToX509(oid)
		c := &x509.Certificate{PublicKey: key}
		if err := c.CheckSignature(algo, msg, signature); err != nil {
			return serrors.Wrap("verifying signature", err, "algorithm", sigalg.Name(oid))
		}
		return nil
	}
	if err := sigalg.Verify(oid, key, msg, signature); err != nil {
		return serrors.Wrap("verifying signature", err, "algorithm", sigalg.Name(oid))
	}
	return nil
}

func computeSignatureInput(algo SignatureAlgorithm, hdrAndBody []byte,
	associatedData ...[]byte,
) ([]byte, crypto.Hash) {
	return computeSignatureInputHash(signatureAlgorithmDetails[algo].hash, hdrAndBody,
		associatedData...)
}

func computeSignatureInputHash(hash crypto.Hash, hdrAndBody []byte,
	associatedData ...[]byte,
) ([]byte, crypto.Hash) {
	if hash == 0 {
		input := make([]byte, len(hdrAndBody)+associatedDataLen(associatedData...))
		copy(input, hdrAndBody)
		offset := len(hdrAndBody)
		for _, d := range associatedData {
			copy(input[offset:], d)
			offset += len(d)
		}
		return input, hash
	}
	if !hash.Available() {
		panic(fmt.Sprintf("unavailable hash algorithm: %#v", hash))
	}
	h := hash.New()
	h.Write(hdrAndBody)
	for _, d := range associatedData {
		h.Write(d)
	}
	return h.Sum(nil), hash
}

func checkPubKeyAlgo(signAlgo SignatureAlgorithm, pubKey crypto.PublicKey) error {
	d, ok := signatureAlgorithmDetails[signAlgo]
	if !ok {
		return serrors.New("unsupported signature algorithm", "signature_algorithm", signAlgo)
	}
	switch pubKey.(type) {
	case *ecdsa.PublicKey:
		if d.pubKeyAlgo != pkECDSA {
			return serrors.New("signature algorithm is incompatible with key",
				"signature_algorithm", signAlgo, "public_key_algorithm", "ECDSA")
		}
		return nil
	default:
		return serrors.New("unsupported public key algorithm", "type", fmt.Sprintf("%T", pubKey))
	}
}

// UnverifiedHeader represents the header that was extracted without
// verification. The contents of this type should not be trusted.
type UnverifiedHeader Header

// ExtractUnverifiedHeader extracts the header from the signed message without
// verification. The caller can use it to identify the appropriate key for
// verification.
func ExtractUnverifiedHeader(signed *cryptopb.SignedMessage) (*UnverifiedHeader, error) {
	hdr, _, err := extractHeaderAndBody(signed)
	return (*UnverifiedHeader)(hdr), err
}

// UnverifiedBody represents the body that was extracted without verification.
// The contents should not be trusted.
type UnverifiedBody []byte

// ExtractUnverifiedBody extracts the body from the signed message without
// verification. The caller should not trust the contents.
func ExtractUnverifiedBody(signed *cryptopb.SignedMessage) (UnverifiedBody, error) {
	_, body, err := extractHeaderAndBody(signed)
	return body, err
}

func extractHeaderAndBody(signed *cryptopb.SignedMessage) (*Header, []byte, error) {
	if signed == nil {
		return nil, nil, serrors.New("nil message")
	}
	var hdrAndBody cryptopb.HeaderAndBody
	if err := proto.Unmarshal(signed.HeaderAndBody, &hdrAndBody); err != nil {
		return nil, nil, err
	}
	var hdr cryptopb.Header
	if err := proto.Unmarshal(hdrAndBody.Header, &hdr); err != nil {
		return nil, nil, err
	}
	var ts time.Time
	if hdr.Timestamp != nil {
		ts = hdr.Timestamp.AsTime()
	}
	var oid asn1.ObjectIdentifier
	if len(hdr.SignatureAlgorithmOid) != 0 {
		var err error
		if oid, err = sigalg.Unmarshal(hdr.SignatureAlgorithmOid); err != nil {
			return nil, nil, serrors.Wrap("parsing signature algorithm OID", err)
		}
	}
	return &Header{
		SignatureAlgorithm:    signatureAlgorithmFromPB(hdr.SignatureAlgorithm),
		VerificationKeyID:     hdr.VerificationKeyId,
		Timestamp:             ts,
		Metadata:              hdr.Metadata,
		AssociatedDataLength:  int(hdr.AssociatedDataLength),
		SignatureAlgorithmOID: oid,
	}, hdrAndBody.Body, nil
}

func associatedDataLen(associatedData ...[]byte) int {
	var associatedDataLen int
	for _, d := range associatedData {
		associatedDataLen += len(d)
	}
	return associatedDataLen
}
