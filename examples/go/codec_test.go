package shop

import (
	"bytes"
	"testing"
)

func FuzzSound(f *testing.F) {
	f.Add([]byte("order 41"))
	f.Fuzz(func(t *testing.T, data []byte) {
		// A promise, not just "did not crash": decoding what was encoded gives the original back.
		back, err := Decode(Encode(data))
		if err != nil || !bytes.Equal(back, data) {
			t.Fatalf("%q does not round-trip", data)
		}
	})
}

func FuzzPlanted(f *testing.F) {
	f.Add([]byte("order 41"))
	f.Fuzz(func(t *testing.T, data []byte) {
		FirstField(data)
	})
}
