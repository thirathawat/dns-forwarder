package dnsmsg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// Size limits from section 2.3.4. A name's size includes its length bytes and final zero.
const (
	maxLabelSize = 63
	maxNameSize  = 255
)

// Name is a domain name in uncompressed wire format with ASCII letters in lower case.
// Names that DNS treats as equal are equal with ==.
type Name string

// Type is the type of a resource record.
type Type uint16

// Record types from sections 3.2.2 and 3.2.3, RFC 1995 and RFC 3596.
const (
	TypeA    Type = 1
	TypeAAAA Type = 28
	TypeIXFR Type = 251
	TypeAXFR Type = 252
)

// Class is the class of a resource record.
type Class uint16

// ClassIN is the Internet class.
const ClassIN Class = 1

// Question names the records a query asks for.
type Question struct {
	Name  Name
	Type  Type
	Class Class
}

// Message is a DNS message with exactly one question. Use [ParseMessage] to make one.
type Message struct {
	Header   Header
	Question Question

	bytes       []byte
	questionEnd int
}

// ParseMessage reads the header and question of msg, and ignores what follows them.
// The message keeps a reference to msg.
func ParseMessage(msg []byte) (Message, error) {
	header, err := ParseHeader(msg)
	if err != nil {
		return Message{}, err
	}
	if header.questionCount != 1 {
		return Message{}, fmt.Errorf("message has %d questions, want 1", header.questionCount)
	}
	question, size, err := parseQuestion(msg[headerSize:])
	if err != nil {
		return Message{}, fmt.Errorf("parse question: %w", err)
	}
	return Message{
		Header:      header,
		Question:    question,
		bytes:       msg,
		questionEnd: headerSize + size,
	}, nil
}

// Reply returns a message that answers m with rcode and no records.
func (m Message) Reply(rcode RCode) []byte {
	header := m.Header.reply(rcode)
	header.questionCount = 1
	// Copying the original question echoes its letter case, which some clients check.
	return append(header.encode(), m.bytes[headerSize:m.questionEnd]...)
}

// Bytes returns the whole message in wire format. The caller must not change it.
func (m Message) Bytes() []byte { return m.bytes }

// WithID returns a copy of m that has the given ID.
func (m Message) WithID(id uint16) Message {
	m.bytes = bytes.Clone(m.bytes)
	SetID(m.bytes, id)
	m.Header.ID = id
	return m
}

// IsAnsweredBy reports whether msg is a response to m, with the same ID and question.
func (m Message) IsAnsweredBy(msg []byte) bool {
	reply, err := ParseMessage(msg)
	return err == nil && reply.Header.IsResponse() && reply.Header.ID == m.Header.ID && reply.Question == m.Question
}

// SetID replaces the ID in msg, which must hold at least a header.
func SetID(msg []byte, id uint16) {
	binary.BigEndian.PutUint16(msg, id)
}

func parseQuestion(b []byte) (question Question, size int, err error) {
	name, size, err := parseName(b)
	if err != nil {
		return Question{}, 0, err
	}
	fields := b[size:]
	if len(fields) < 4 {
		return Question{}, 0, errors.New("type and class are cut short")
	}
	return Question{
		Name:  name,
		Type:  Type(binary.BigEndian.Uint16(fields)),
		Class: Class(binary.BigEndian.Uint16(fields[2:])),
	}, size + 4, nil
}

// parseName reads the name at the start of b.
// It rejects compression pointers because a question has no earlier name to point to.
func parseName(b []byte) (name Name, size int, err error) {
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
