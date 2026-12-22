// Package dnsmsg reads the parts of DNS messages that a forwarder acts on and builds replies.
// Section numbers in its comments refer to RFC 1035 unless they name another RFC.
package dnsmsg

import (
	"encoding/binary"
	"fmt"
)

// MaxSize is the largest DNS message, in bytes, that UDP or TCP can carry.
const MaxSize = 65535

const headerSize = 12

const (
	flagResponse           = 1 << 15
	flagTruncated          = 1 << 9
	flagRecursionDesired   = 1 << 8
	flagRecursionAvailable = 1 << 7
	flagCheckingDisabled   = 1 << 4 // RFC 4035 section 3.2.2

	opcodeShift = 11
	opcodeMask  = 0xf << opcodeShift
	rcodeMask   = 0xf
)

// Opcode is the kind of operation a message asks for.
type Opcode uint8

// OpcodeQuery is a standard query.
const OpcodeQuery Opcode = 0

// RCode is the outcome that a reply reports.
type RCode uint8

// Response codes from section 4.1.1.
const (
	RCodeSuccess        RCode = 0
	RCodeFormatError    RCode = 1
	RCodeServerFailure  RCode = 2
	RCodeNameError      RCode = 3
	RCodeNotImplemented RCode = 4
)

// Header is the fixed-size start of a DNS message, defined in section 4.1.1.
type Header struct {
	ID              uint16
	flags           uint16
	questionCount   uint16
	answerCount     uint16
	authorityCount  uint16
	additionalCount uint16
}

// ParseHeader reads the header of msg.
func ParseHeader(msg []byte) (Header, error) {
	if len(msg) < headerSize {
		return Header{}, fmt.Errorf("message has %d bytes, fewer than a %d-byte header", len(msg), headerSize)
	}
	return Header{
		ID:              binary.BigEndian.Uint16(msg),
		flags:           binary.BigEndian.Uint16(msg[2:]),
		questionCount:   binary.BigEndian.Uint16(msg[4:]),
		answerCount:     binary.BigEndian.Uint16(msg[6:]),
		authorityCount:  binary.BigEndian.Uint16(msg[8:]),
		additionalCount: binary.BigEndian.Uint16(msg[10:]),
	}, nil
}

// IsResponse reports whether the message is a reply rather than a query.
func (h Header) IsResponse() bool { return h.flags&flagResponse != 0 }

// IsTruncated reports whether the sender cut the message short to fit its transport.
func (h Header) IsTruncated() bool { return h.flags&flagTruncated != 0 }

// Opcode returns the kind of operation the message asks for.
func (h Header) Opcode() Opcode { return Opcode(h.flags & opcodeMask >> opcodeShift) }

// RCode returns the outcome the message reports.
func (h Header) RCode() RCode { return RCode(h.flags & rcodeMask) }

// Reply returns a message that answers h with rcode and has no other sections.
// Use it when the question cannot be read. Otherwise use [Message.Reply].
func (h Header) Reply(rcode RCode) []byte {
	return h.reply(rcode).encode()
}

func (h Header) reply(rcode RCode) Header {
	kept := h.flags & (opcodeMask | flagRecursionDesired | flagCheckingDisabled)
	return Header{
		ID:    h.ID,
		flags: kept | flagResponse | flagRecursionAvailable | uint16(rcode),
	}
}

func (h Header) encode() []byte {
	msg := make([]byte, headerSize)
	binary.BigEndian.PutUint16(msg, h.ID)
	binary.BigEndian.PutUint16(msg[2:], h.flags)
	binary.BigEndian.PutUint16(msg[4:], h.questionCount)
	binary.BigEndian.PutUint16(msg[6:], h.answerCount)
	binary.BigEndian.PutUint16(msg[8:], h.authorityCount)
	binary.BigEndian.PutUint16(msg[10:], h.additionalCount)
	return msg
}
