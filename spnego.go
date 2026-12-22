package main

import (
	"errors"
	"fmt"
)

var (
	spnegoOID = []byte{0x2b, 0x06, 0x01, 0x05, 0x05, 0x02}
	ntlmOID   = []byte{0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a}
)

func derLen(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n <= 0xff:
		return []byte{0x81, byte(n)}
	case n <= 0xffff:
		return []byte{0x82, byte(n >> 8), byte(n)}
	default:
		return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

func der(tag byte, content []byte) []byte {
	out := make([]byte, 0, 1+len(derLen(len(content)))+len(content))
	out = append(out, tag)
	out = append(out, derLen(len(content))...)
	out = append(out, content...)
	return out
}

func mechTypesDER() []byte {
	return der(0x30, der(0x06, ntlmOID))
}

func buildNegTokenInit(type1 []byte) []byte {
	mechToken := der(0xa2, der(0x04, type1))
	seq := der(0xa0, mechTypesDER())
	seq = append(seq, mechToken...)
	init := der(0xa0, der(0x30, seq))
	gss := append(der(0x06, spnegoOID), init...)
	return der(0x60, gss)
}

func buildNegTokenResp(type3 []byte, mechListMIC []byte) []byte {
	inner := der(0xa2, der(0x04, type3))
	if mechListMIC != nil {
		inner = append(inner, der(0xa3, der(0x04, mechListMIC))...)
	}
	resp := der(0xa1, der(0x30, inner))
	return resp
}

// readDER reads one TLV, returning tag, content and total bytes consumed.
func readDER(b []byte) (tag byte, content []byte, total int, err error) {
	if len(b) < 2 {
		return 0, nil, 0, errors.New("short DER")
	}
	tag = b[0]
	l := int(b[1])
	p := 2
	if l&0x80 != 0 {
		n := l & 0x7f
		if n == 0 || n > 3 || len(b) < 2+n {
			return 0, nil, 0, errors.New("bad DER length")
		}
		l = 0
		for i := 0; i < n; i++ {
			l = (l << 8) | int(b[2+i])
		}
		p = 2 + n
	}
	if p+l > len(b) {
		return 0, nil, 0, errors.New("truncated DER")
	}
	return tag, b[p : p+l], p + l, nil
}

// parseNegTokenResp extracts the NTLM challenge token from a SPNEGO
// NegTokenResp (or accepts a bare NTLMSSP message).
func parseNegTokenResp(data []byte) ([]byte, error) {
	if len(data) >= 8 && string(data[:8]) == "NTLMSSP\x00" {
		return data, nil
	}
	if len(data) == 0 {
		return nil, errors.New("empty SPNEGO token")
	}
	tag, content, _, err := readDER(data)
	if err != nil {
		return nil, err
	}
	if tag != 0xa1 {
		return nil, fmt.Errorf("unexpected SPNEGO outer tag 0x%x", tag)
	}
	st, seq, _, err := readDER(content)
	if err != nil {
		return nil, err
	}
	if st != 0x30 {
		return nil, fmt.Errorf("unexpected SPNEGO sequence tag 0x%x", st)
	}
	rest := seq
	for len(rest) > 0 {
		t, c, n, err := readDER(rest)
		if err != nil {
			return nil, err
		}
		rest = rest[n:]
		if t == 0xa2 { // responseToken [2] OCTET STRING
			ot, ostr, _, err := readDER(c)
			if err != nil {
				return nil, err
			}
			if ot != 0x04 {
				return nil, fmt.Errorf("responseToken is not OCTET STRING (0x%x)", ot)
			}
			return ostr, nil
		}
	}
	return nil, errors.New("no responseToken in SPNEGO NegTokenResp")
}
