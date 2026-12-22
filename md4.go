package main

import (
	"encoding/binary"
	"math/bits"
)

// md4Sum is a small, self-contained RFC 1320 MD4 implementation.
// It is needed for NTOWFv1 (the NT hash) used by NTLMv2.
func md4Sum(msg []byte) []byte {
	origLen := uint64(len(msg)) * 8
	buf := make([]byte, len(msg))
	copy(buf, msg)
	buf = append(buf, 0x80)
	for len(buf)%64 != 56 {
		buf = append(buf, 0)
	}
	var lb [8]byte
	binary.LittleEndian.PutUint64(lb[:], origLen)
	buf = append(buf, lb[:]...)

	var h0, h1, h2, h3 uint32 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476

	for off := 0; off < len(buf); off += 64 {
		var x [16]uint32
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(buf[off+i*4 : off+i*4+4])
		}
		a, b, c, d := h0, h1, h2, h3

		// Round 1
		r1 := [16]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
		s1 := [4]int{3, 7, 11, 19}
		for i, k := range r1 {
			f := (b & c) | (^b & d)
			a = bits.RotateLeft32(a+f+x[k], s1[i%4])
			a, b, c, d = d, a, b, c
		}
		// Round 2
		r2 := [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
		s2 := [4]int{3, 5, 9, 13}
		for i, k := range r2 {
			g := (b & c) | (b & d) | (c & d)
			a = bits.RotateLeft32(a+g+x[k]+0x5a827999, s2[i%4])
			a, b, c, d = d, a, b, c
		}
		// Round 3
		r3 := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		s3 := [4]int{3, 9, 11, 15}
		for i, k := range r3 {
			h := b ^ c ^ d
			a = bits.RotateLeft32(a+h+x[k]+0x6ed9eba1, s3[i%4])
			a, b, c, d = d, a, b, c
		}

		h0 += a
		h1 += b
		h2 += c
		h3 += d
	}

	out := make([]byte, 16)
	binary.LittleEndian.PutUint32(out[0:4], h0)
	binary.LittleEndian.PutUint32(out[4:8], h1)
	binary.LittleEndian.PutUint32(out[8:12], h2)
	binary.LittleEndian.PutUint32(out[12:16], h3)
	return out
}
