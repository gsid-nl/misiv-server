package smtp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"math/rand"
	"testing"
	"testing/iotest"
)

// readData and limitLines are what dataReader and lineLimitReader did before they were made
// faster: one byte at a time. The tests compare the two.
func readData(in []byte) (out []byte, err error) {
	const (
		beginLine = iota
		dot
		dotCR
		cr
		data
	)
	state := beginLine
	for _, c := range in {
		switch state {
		case beginLine:
			if c == '.' {
				state = dot
				continue
			}
			if c == '\r' {
				state = cr
				break
			}
			state = data
		case dot:
			if c == '\r' {
				state = dotCR
				continue
			}
			state = data
		case dotCR:
			if c == '\n' {
				return out, nil
			}
			state = data
		case cr:
			if c == '\n' {
				state = beginLine
				break
			}
			state = data
		case data:
			if c == '\r' {
				state = cr
			}
		}
		out = append(out, c)
	}
	return out, io.ErrUnexpectedEOF
}

func limitLines(in []byte, limit int) error {
	length := 0
	for _, c := range in {
		if c == '\n' {
			length = 0
		}
		length++
		if length > limit {
			return ErrTooLongLine
		}
	}
	return nil
}

func TestReadersAsBefore(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	ended, tooLong := 0, 0
	for i := 0; i < 200000; i++ {
		in := make([]byte, random.Intn(40))
		for j := range in {
			in[j] = "\r\r\r\n\n\n...ab"[random.Intn(11)]
		}
		if random.Intn(2) == 0 {
			in = append(in, "\r\n.\r\nQUIT"...)
		}
		var source io.Reader = bytes.NewReader(in)
		if random.Intn(2) == 0 {
			source = iotest.OneByteReader(source)
		} else if random.Intn(2) == 0 {
			source = iotest.HalfReader(source)
		}

		want, wantErr := readData(in)
		r := &dataReader{r: bufio.NewReaderSize(source, 16)}
		var got []byte
		var err error
		for err == nil {
			b := make([]byte, 1+random.Intn(10))
			var n int
			n, err = r.Read(b)
			got = append(got, b[:n]...)
		}
		if err == io.EOF {
			err = nil
			ended++
		}
		if !bytes.Equal(got, want) || err != wantErr {
			t.Fatalf("%q: got %q, %v; want %q, %v", in, got, err, want, wantErr)
		}

		limit := 1 + random.Intn(12)
		_, err = io.Copy(io.Discard, &lineLimitReader{R: bytes.NewReader(in), LineLimit: limit})
		if want := limitLines(in, limit); !errors.Is(err, want) {
			t.Fatalf("%q, at most %d: got %v, want %v", in, limit, err, want)
		} else if want != nil {
			tooLong++
		}
	}
	if ended < 1000 || tooLong < 1000 {
		t.Errorf("only %d messages that end and %d lines that are too long", ended, tooLong)
	}
}
