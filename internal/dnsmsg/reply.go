package dnsmsg

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
)

// recordFieldsSize covers the type, class, TTL and data length after a record's name.
const recordFieldsSize = 10

// Reply is a response that can be stored and sent again later.
type Reply struct {
	bytes      []byte
	ttlOffsets []int
	lifetime   time.Duration
}

// ParseReply reads the records of msg. The reply keeps a reference to msg.
// It does not check compression pointers, record data or bytes after the last record.
func ParseReply(msg []byte) (Reply, error) {
	message, err := ParseMessage(msg)
	if err != nil {
		return Reply{}, err
	}
	header := message.Header
	authorityStart := int(header.answerCount)
	additionalStart := authorityStart + int(header.authorityCount)

	var ttlOffsets []int
	hasAnswer, hasSOA := false, false
	lowest := uint32(math.MaxUint32)
	offset := message.questionEnd
	for i := range additionalStart + int(header.additionalCount) {
		r, err := parseRecord(msg, offset)
		if err != nil {
			return Reply{}, fmt.Errorf("parse record %d: %w", i+1, err)
		}
		offset = r.end
		// An OPT record keeps flags where others have a TTL, as RFC 6891 section 6.1.3 defines.
		if r.recordType == typeOPT {
			continue
		}
		ttlOffsets = append(ttlOffsets, r.ttlOffset)
		lowest = min(lowest, r.ttl)
		// An alias alone does not answer a question about another type.
		if i < authorityStart && (r.recordType == message.Question.Type || message.Question.Type == typeANY) {
			hasAnswer = true
		}
		if r.recordType == typeSOA && authorityStart <= i && i < additionalStart {
			hasSOA = true
			lowest = min(lowest, r.soaMinimum)
		}
	}

	reply := Reply{bytes: msg, ttlOffsets: ttlOffsets}
	rcode := header.RCode()
	// RFC 2308 section 5 advises against storing a negative reply that has no SOA record.
	isStorable := rcode == RCodeSuccess && (hasAnswer || hasSOA) || rcode == RCodeNameError && hasSOA
	if isStorable && !header.IsTruncated() {
		reply.lifetime = time.Duration(lowest) * time.Second
	}
	return reply, nil
}

// Lifetime returns how long the reply may be stored, or zero if it must not be.
func (r Reply) Lifetime() time.Duration { return r.lifetime }

// Aged returns a copy of the message whose TTLs are lower by the whole seconds in age.
// Age must not exceed the reply's lifetime.
func (r Reply) Aged(age time.Duration) []byte {
	msg := bytes.Clone(r.bytes)
	seconds := uint32(age / time.Second)
	for _, offset := range r.ttlOffsets {
		ttl := msg[offset:]
		binary.BigEndian.PutUint32(ttl, parseTTL(ttl)-seconds)
	}
	return msg
}

type record struct {
	recordType Type
	ttl        uint32
	ttlOffset  int
	// soaMinimum is how long a missing name may be remembered. It is set only for SOA records.
	soaMinimum uint32
	end        int
}

func parseRecord(msg []byte, offset int) (record, error) {
	nameSize, err := compressedNameSize(msg[offset:])
	if err != nil {
		return record{}, err
	}
	fields := msg[offset+nameSize:]
	if len(fields) < recordFieldsSize {
		return record{}, errors.New("record fields are cut short")
	}
	data := fields[recordFieldsSize:]
	dataSize := int(binary.BigEndian.Uint16(fields[8:]))
	if len(data) < dataSize {
		return record{}, errors.New("record data is cut short")
	}
	r := record{
		recordType: Type(binary.BigEndian.Uint16(fields)),
		ttl:        parseTTL(fields[4:]),
		ttlOffset:  offset + nameSize + 4,
		end:        offset + nameSize + recordFieldsSize + dataSize,
	}
	if r.recordType == typeSOA {
		// The minimum is the last field of the data, defined in section 3.3.13.
		const minimumSize = 4
		if dataSize < minimumSize {
			return record{}, errors.New("SOA data is cut short")
		}
		r.soaMinimum = parseTTL(data[dataSize-minimumSize:])
	}
	return r, nil
}

// parseTTL reads the TTL at the start of b.
// RFC 2181 section 8 says to read a value with the top bit set as zero.
func parseTTL(b []byte) uint32 {
	ttl := binary.BigEndian.Uint32(b)
	if ttl > math.MaxInt32 {
		return 0
	}
	return ttl
}
