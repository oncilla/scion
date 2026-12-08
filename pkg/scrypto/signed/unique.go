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
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// headerField is the field number of HeaderAndBody.header.
const headerField = 1

// CheckUniqueFields checks that no field of the encoded HeaderAndBody, and no
// field of the Header it contains, appears more than once.
//
// Protobuf decoders keep the last occurrence of a repeated non-repeated field
// (and merge repeated messages), so a HeaderAndBody with a field that appears
// twice can decode to different values in different implementations. Signed
// input that must be interpreted in exactly one way, such as the body of an
// AS entry that additional signatures cover, is therefore only accepted if
// every field appears at most once.
func CheckUniqueFields(hdrAndBody []byte) error {
	header, err := uniqueFields(hdrAndBody, headerField)
	if err != nil {
		return serrors.Wrap("header_and_body", err)
	}
	if _, err := uniqueFields(header, -1); err != nil {
		return serrors.Wrap("header", err)
	}
	return nil
}

// uniqueFields scans the encoded message and returns an error if a field
// number appears more than once. It returns the value of the bytes field
// with number want, if present.
func uniqueFields(b []byte, want protowire.Number) ([]byte, error) {
	seen := map[protowire.Number]bool{}
	var value []byte
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, serrors.Wrap("parsing tag", protowire.ParseError(n))
		}
		b = b[n:]
		if seen[num] {
			return nil, serrors.New("repeated field", "field", int(num))
		}
		seen[num] = true
		if num == want && typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b)
			if m < 0 {
				return nil, serrors.Wrap("parsing field", protowire.ParseError(m),
					"field", int(num))
			}
			value = v
		}
		m := protowire.ConsumeFieldValue(num, typ, b)
		if m < 0 {
			return nil, serrors.Wrap("parsing field", protowire.ParseError(m), "field", int(num))
		}
		b = b[m:]
	}
	return value, nil
}
