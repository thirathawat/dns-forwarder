package dnsmsg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// pointerFlag marks a 2-byte pointer to an earlier name in the message, defined in section 4.1.4.
const pointerFlag = 0xc000

// Type is the type of a resource record.
type Type uint16

// Record types from sections 3.2.2 and 3.2.3, RFC 1995, RFC 3596 and RFC 6891.
const (
	TypeA    Type = 1
	TypeAAAA Type = 28
	TypeIXFR Type = 251
	TypeAXFR Type = 252

	typeSOA Type = 6
	typeOPT Type = 41
	typeANY Type = 255
)

// AddressType returns the type of record that holds addr.
func AddressType(addr netip.Addr) Type {
	if addr.Is4() {
		return TypeA
	}
	return TypeAAAA
}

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
	return m.echoQuestion(m.Header.reply(rcode))
}

// AddressReply returns a message that answers m with one record for each address.
// Clients may remember the records for ttl, which is rounded down to whole seconds.
func (m Message) AddressReply(addrs []netip.Addr, ttl time.Duration) []byte {
	header := m.Header.reply(RCodeSuccess)
	header.answerCount = uint16(len(addrs))
	reply := m.echoQuestion(header)
	for _, addr := range addrs {
		data := addr.AsSlice()
		reply = binary.BigEndian.AppendUint16(reply, pointerFlag|headerSize)
		reply = binary.BigEndian.AppendUint16(reply, uint16(AddressType(addr)))
		reply = binary.BigEndian.AppendUint16(reply, uint16(ClassIN))
		reply = binary.BigEndian.AppendUint32(reply, uint32(ttl/time.Second))
		reply = binary.BigEndian.AppendUint16(reply, uint16(len(data)))
		reply = append(reply, data...)
	}
	return reply
}

// TruncatedReply returns a message without records that tells the client to ask again over TCP.
func (m Message) TruncatedReply() []byte {
	header := m.Header.reply(RCodeSuccess)
	header.flags |= flagTruncated
	return m.echoQuestion(header)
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

// echoQuestion copies the original question after header to keep its letter case, which some clients check.
func (m Message) echoQuestion(header Header) []byte {
	header.questionCount = 1
	return append(header.encode(), m.bytes[headerSize:m.questionEnd]...)
}

func parseQuestion(b []byte) (question Question, size int, err error) {
	name, size, err := parseWireName(b)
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
