package dnsmsg

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// Size limits from section 2.3.4. A name's size includes its length bytes and final zero.
const (
	maxLabelSize = 63
	maxNameSize  = 255
)

// Name is a domain name in uncompressed wire format with ASCII letters in lower case.
// Names that DNS treats as equal are equal with ==.
type Name string

// ParseName reads a dotted name such as "nas.home". A final dot changes nothing.
// It has no escapes, so a label cannot contain a dot.
func ParseName(s string) (Name, error) {
	var wire []byte
	for label := range strings.SplitSeq(strings.TrimSuffix(s, "."), ".") {
		if label == "" {
			return "", errors.New("name has an empty label")
		}
		if len(label) > maxLabelSize {
			return "", fmt.Errorf("label %q is longer than %d bytes", label, maxLabelSize)
		}
		wire = append(wire, byte(len(label)))
		wire = append(wire, label...)
	}
	wire = append(wire, 0)
	if len(wire) > maxNameSize {
		return "", fmt.Errorf("name is longer than %d bytes", maxNameSize)
	}
	return Name(lowerASCII(wire)), nil
}

// parseWireName reads the name at the start of b.
// It rejects compression pointers because a question has no earlier name to point to.
func parseWireName(b []byte) (name Name, size int, err error) {
	for size < len(b) {
		labelSize := int(b[size])
		if labelSize > maxLabelSize {
			return "", 0, fmt.Errorf("label starts with %#x, want a length of at most %d", labelSize, maxLabelSize)
		}
		size += 1 + labelSize
		if size > maxNameSize {
			return "", 0, fmt.Errorf("name is longer than %d bytes", maxNameSize)
		}
		if labelSize == 0 {
			// Length bytes are at most 63, below any letter, so they stay as they are.
			return Name(lowerASCII(b[:size])), size, nil
		}
	}
	return "", 0, errors.New("name is cut short")
}

// lowerASCII leaves bytes outside ASCII alone, unlike bytes.ToLower, which decodes UTF-8.
func lowerASCII(b []byte) []byte {
	lower := bytes.Clone(b)
	for i, c := range lower {
		if 'A' <= c && c <= 'Z' {
			lower[i] = c + 'a' - 'A'
		}
	}
	return lower
}
