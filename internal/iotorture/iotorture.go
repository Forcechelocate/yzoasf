// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
package iotorture

import (
	"io"
	"math/rand"
)

// OneByteReader forces reading exactly one byte at a time.
type OneByteReader struct {
	R io.Reader
}

func (r *OneByteReader) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	return r.R.Read(p[:1])
}

// FragmentedReader returns random chunk sizes to test SIMD boundary misalignments.
type FragmentedReader struct {
	R io.Reader
}

func (r *FragmentedReader) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Chunks around SIMD boundaries
	sizes := []int{1, 63, 64, 65, 127, 128, 129, 511, 512, 513}
	size := sizes[rand.Intn(len(sizes))]
	if size > len(p) {
		size = len(p)
	}
	return r.R.Read(p[:size])
}

// FragmentedWriter forces writes in random or small chunks.
type FragmentedWriter struct {
	W io.Writer
}

func (w *FragmentedWriter) Write(p []byte) (n int, err error) {
	sizes := []int{1, 63, 64, 65, 127, 128, 129, 511, 512, 513}
	total := 0
	for total < len(p) {
		size := sizes[rand.Intn(len(sizes))]
		remain := len(p) - total
		if size > remain {
			size = remain
		}
		nw, err := w.W.Write(p[total : total+size])
		total += nw
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
