// Package shop is a tiny codec to fuzz: bytes to hex and back.
package shop

import "encoding/hex"

func Encode(data []byte) string { return hex.EncodeToString(data) }

func Decode(text string) ([]byte, error) { return hex.DecodeString(text) }

// FirstField has the planted bug: a length is trusted without being checked.
func FirstField(data []byte) []byte {
	if len(data) >= 2 && data[0] == '!' {
		return data[2 : 2+int(data[1])]
	}
	return data
}
