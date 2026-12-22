package dnsmsg

import (
	"encoding/binary"
	"fmt"
	"io"
)

// lengthSize is the size of the length that comes before each message on a TCP connection.
// Section 4.2.2 defines it.
const lengthSize = 2

// ReadMessage reads the next message from a TCP connection.
// It returns [io.EOF] if the stream ends before the message starts.
func ReadMessage(r io.Reader) ([]byte, error) {
	var length [lengthSize]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(r, msg); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return msg, nil
}

// WriteMessage writes msg to a TCP connection in one call to Write.
// It returns an error if msg is longer than [MaxSize].
func WriteMessage(w io.Writer, msg []byte) error {
	if len(msg) > MaxSize {
		return fmt.Errorf("message has %d bytes, more than %d", len(msg), MaxSize)
	}
	framed := binary.BigEndian.AppendUint16(make([]byte, 0, lengthSize+len(msg)), uint16(len(msg)))
	_, err := w.Write(append(framed, msg...))
	return err
}
