package util

import (
	"bytes"
	"io"
)

// maxPresizedBodyBytes bounds the buffer allocated on the word of a Content-Length header alone.
const maxPresizedBodyBytes = 32 << 20

// ReadSized reads r to its end. A plausible size, e.g. from Content-Length, gives one exact allocation
// instead of the repeated growing and copying of io.ReadAll.
func ReadSized(r io.Reader, size int64) ([]byte, error) {
	if size <= 0 || size > maxPresizedBodyBytes {
		return io.ReadAll(r)
	}
	buf := bytes.NewBuffer(make([]byte, 0, size+bytes.MinRead))
	_, err := buf.ReadFrom(r)
	return buf.Bytes(), err
}
