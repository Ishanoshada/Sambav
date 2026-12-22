package main

import (
	"bytes"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NTLMSSP negotiate flags ([MS-NLMP] 2.2.2.5)
const (
	ntlmNegotiateUnicode            uint32 = 0x00000001
	ntlmRequestTarget               uint32 = 0x00000004
	ntlmNegotiateSign               uint32 = 0x00000010
	ntlmNegotiateSeal               uint32 = 0x00000020
	ntlmNegotiateNTLM               uint32 = 0x00000200
	ntlmNegotiateAlwaysSign         uint32 = 0x00008000
	ntlmTargetTypeDomain            uint32 = 0x00010000
	ntlmTargetTypeServer            uint32 = 0x00020000
	ntlmNegotiateExtendedSessionSec uint32 = 0x00080000
	ntlmNegotiateTargetInfo         uint32 = 0x00800000
	ntlmNegotiateVersion            uint32 = 0x02000000
	ntlmNegotiate128                uint32 = 0x20000000
	ntlmNegotiateKeyExch            uint32 = 0x40000000
	ntlmNegotiate56                 uint32 = 0x80000000

	ntlmType1Base = ntlmNegotiateUnicode | ntlmRequestTarget | ntlmNegotiateSign |
		ntlmNegotiateSeal | ntlmNegotiateNTLM | ntlmNegotiateAlwaysSign |
		ntlmNegotiateExtendedSessionSec | ntlmNegotiateTargetInfo |
		ntlmNegotiate128 | ntlmNegotiateKeyExch | ntlmNegotiate56
	ntlmType1Signing = ntlmNegotiateKeyExch | ntlmNegotiateSign | ntlmNegotiateAlwaysSign | ntlmNegotiateSeal
)

const (
	avEOL           = 0x0000
	avHostname      = 0x0001
	avDomainName    = 0x0002
	avDNSHostname   = 0x0003
	avDNSDomainName = 0x0004
	avFlags         = 0x0006
	avTime          = 0x0007
	avTargetName    = 0x0009

	msvAvFlagsMICPresent = 0x00000002
)

func utf16le(s string) []byte {
	// Convert runes to UTF-16LE manually (handles non-BMP via surrogate pairs).
	out := make([]byte, 0, len(s)*2)
	for _, r := range s {
		if r < 0x10000 {
			out = append(out, byte(r), byte(r>>8))
		} else {
			r -= 0x10000
			hi := 0xD800 + (r >> 10)
			lo := 0xDC00 + (r & 0x3FF)
			out = append(out, byte(hi), byte(hi>>8), byte(lo), byte(lo>>8))
		}
	}
	return out
}

func hmacMD5(key, data []byte) []byte {
	h := md5.New()
	// HMAC per RFC 2104
	block := 64
	k := key
	if len(k) > block {
		s := md5.Sum(k)
		k = s[:]
	}
	ipad := make([]byte, block)
	opad := make([]byte, block)
	copy(ipad, k)
	copy(opad, k)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	h.Write(ipad)
	h.Write(data)
	inner := h.Sum(nil)
	h.Reset()
	h.Write(opad)
	h.Write(inner)
	return h.Sum(nil)
}

func ntowfv1(password string) []byte {
	return md4Sum(utf16le(password))
}

func ntowfv2(user, password, domain string) []byte {
	return hmacMD5(ntowfv1(password), utf16le(strings.ToUpper(user)+domain))
}

func rc4Crypt(key, data []byte) []byte {
	c, err := rc4.NewCipher(key)
	if err != nil {
		// RC4 accepts any key length in Go; this should never happen.
		panic(err)
	}
	out := make([]byte, len(data))
	c.XORKeyStream(out, data)
	return out
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// ---- NTLMSSP messages ----

func buildNTLMType1(withVersion bool) []byte {
	flags := ntlmType1Base | ntlmType1Signing
	if withVersion {
		flags |= ntlmNegotiateVersion
	}
	b := make([]byte, 32)
	copy(b[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:12], 1)
	binary.LittleEndian.PutUint32(b[12:16], flags)
	// domain/host fields all zero (empty, no offsets)
	if withVersion {
		// VERSION: 10.0.19041, NTLM revision 15
		v := []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15}
		b = append(b, v...)
	}
	return b
}

type ntlmChallenge struct {
	Raw        []byte
	Flags      uint32
	Challenge  [8]byte
	TargetInfo []byte
}

func parseNTLMChallenge(data []byte) (*ntlmChallenge, error) {
	if len(data) < 32 || !bytes.Equal(data[:8], []byte("NTLMSSP\x00")) {
		return nil, errors.New("not an NTLMSSP message")
	}
	if binary.LittleEndian.Uint32(data[8:12]) != 2 {
		return nil, fmt.Errorf("unexpected NTLM message type %d", binary.LittleEndian.Uint32(data[8:12]))
	}
	c := &ntlmChallenge{Raw: append([]byte(nil), data...)}
	c.Flags = binary.LittleEndian.Uint32(data[20:24])
	copy(c.Challenge[:], data[24:32])
	tlen := int(binary.LittleEndian.Uint16(data[40:42]))
	toff := int(binary.LittleEndian.Uint32(data[44:48]))
	if toff < 0 || toff+tlen > len(data) {
		return nil, errors.New("invalid NTLM target info offset")
	}
	c.TargetInfo = append([]byte(nil), data[toff:toff+tlen]...)
	return c, nil
}

type avPair struct {
	Type  uint16
	Value []byte
}

func parseAVPairs(data []byte) []avPair {
	var out []avPair
	for len(data) >= 4 {
		t := binary.LittleEndian.Uint16(data[0:2])
		l := int(binary.LittleEndian.Uint16(data[2:4]))
		if t == avEOL {
			break
		}
		if len(data) < 4+l {
			break
		}
		out = append(out, avPair{Type: t, Value: append([]byte(nil), data[4:4+l]...)})
		data = data[4+l:]
	}
	return out
}

func setAV(pairs []avPair, t uint16, v []byte) []avPair {
	for i := range pairs {
		if pairs[i].Type == t {
			pairs[i].Value = append([]byte(nil), v...)
			return pairs
		}
	}
	return append(pairs, avPair{Type: t, Value: append([]byte(nil), v...)})
}

func getAV(pairs []avPair, t uint16) ([]byte, bool) {
	for _, p := range pairs {
		if p.Type == t {
			return p.Value, true
		}
	}
	return nil, false
}

func encodeAVPairs(pairs []avPair) []byte {
	var b bytes.Buffer
	for _, p := range pairs {
		var h [4]byte
		binary.LittleEndian.PutUint16(h[0:2], p.Type)
		binary.LittleEndian.PutUint16(h[2:4], uint16(len(p.Value)))
		b.Write(h[:])
		b.Write(p.Value)
	}
	b.Write([]byte{0, 0, 0, 0})
	return b.Bytes()
}

func filetimeNow() uint64 {
	// 100ns intervals since 1601-01-01
	return uint64(time.Now().UnixNano()/100) + 116444736000000000
}

func putField(b []byte, lenOff int, value []byte, offset int) {
	binary.LittleEndian.PutUint16(b[lenOff:lenOff+2], uint16(len(value)))
	binary.LittleEndian.PutUint16(b[lenOff+2:lenOff+4], uint16(len(value)))
	binary.LittleEndian.PutUint32(b[lenOff+4:lenOff+8], uint32(offset))
}

// buildNTLMType3 constructs an AUTHENTICATE_MESSAGE.
// If includeVersion is true a VERSION field is emitted. If mic is non-nil
// (only used for SMB/SPNEGO), it is written into the 16-byte MIC field.
func buildNTLMType3(type1Flags uint32, type1Raw []byte, ch *ntlmChallenge, type2Raw []byte,
	user, password, domain string, includeVersion bool, includeMIC bool) (msg []byte, exportedKey []byte, respFlags uint32, err error) {

	isAnonymous := user == "" && password == ""

	// 1. Compute the NTLMv2 response (impacket's computeResponseNTLMv2).
	responseKeyNT := ntowfv2(user, password, domain)
	pairs := parseAVPairs(ch.TargetInfo)

	// Add cifs/ + DNS hostname as the target name, as impacket does.
	if dnsHost, ok := getAV(pairs, avDNSHostname); ok {
		tn := append(utf16le("cifs/"), dnsHost...)
		pairs = setAV(pairs, avTargetName, tn)
	}
	if _, ok := getAV(pairs, avTime); !ok {
		var tb [8]byte
		binary.LittleEndian.PutUint64(tb[:], filetimeNow())
		pairs = setAV(pairs, avTime, tb[:])
	}
	if includeMIC {
		var fl uint32
		if v, ok := getAV(pairs, avFlags); ok && len(v) >= 4 {
			fl = binary.LittleEndian.Uint32(v)
		}
		fl |= msvAvFlagsMICPresent
		var fb [4]byte
		binary.LittleEndian.PutUint32(fb[:], fl)
		pairs = setAV(pairs, avFlags, fb[:])
	}

	clientChallenge := randomBytes(8)
	var ts [8]byte
	if v, ok := getAV(pairs, avTime); ok && len(v) >= 8 {
		copy(ts[:], v[:8])
	} else {
		binary.LittleEndian.PutUint64(ts[:], filetimeNow())
	}
	temp := make([]byte, 0, 28+len(encodeAVPairs(pairs)))
	temp = append(temp, 0x01, 0x01, 0, 0, 0, 0, 0, 0)
	temp = append(temp, ts[:]...)
	temp = append(temp, clientChallenge...)
	temp = append(temp, 0, 0, 0, 0)
	temp = append(temp, encodeAVPairs(pairs)...)

	serverChallenge := ch.Challenge[:]
	ntProof := hmacMD5(responseKeyNT, append(append([]byte(nil), serverChallenge...), temp...))
	ntResponse := append(append([]byte(nil), ntProof...), temp...)
	lmResponse := append(hmacMD5(responseKeyNT, append(append([]byte(nil), serverChallenge...), clientChallenge...)), clientChallenge...)
	sessionBaseKey := hmacMD5(responseKeyNT, ntProof)

	if isAnonymous {
		ntResponse = nil
		lmResponse = nil
	}

	// 2. Key exchange (NTLMv2 => keyExchangeKey = sessionBaseKey, anon => zero key).
	keyExchangeKey := sessionBaseKey
	if isAnonymous {
		keyExchangeKey = make([]byte, 16)
	}
	if ch.Flags&ntlmNegotiateKeyExch != 0 {
		exportedKey = randomBytes(16)
	} else {
		exportedKey = append([]byte(nil), keyExchangeKey...)
	}
	var encSessionKey []byte
	if ch.Flags&ntlmNegotiateKeyExch != 0 {
		encSessionKey = rc4Crypt(keyExchangeKey, exportedKey)
	}

	// 3. Response flags: start from Type 1 and drop what the server did not echo.
	respFlags = type1Flags
	if ch.Flags&ntlmNegotiateExtendedSessionSec == 0 {
		respFlags &^= ntlmNegotiateExtendedSessionSec
	}
	if ch.Flags&ntlmNegotiate128 == 0 {
		respFlags &^= ntlmNegotiate128
	}
	if ch.Flags&ntlmNegotiateKeyExch == 0 {
		respFlags &^= ntlmNegotiateKeyExch
	}
	if ch.Flags&ntlmNegotiateSeal == 0 {
		respFlags &^= ntlmNegotiateSeal
	}
	if ch.Flags&ntlmNegotiateSign == 0 {
		respFlags &^= ntlmNegotiateSign
	}
	if ch.Flags&ntlmNegotiateAlwaysSign == 0 {
		respFlags &^= ntlmNegotiateAlwaysSign
	}

	hasVersion := includeVersion && (respFlags&ntlmNegotiateVersion != 0)
	hasMIC := hasVersion && includeMIC
	base := 64
	if hasVersion {
		base += 8
	}
	if hasMIC {
		base += 16
	}

	domainB := utf16le(domain)
	userB := utf16le(user)
	hostB := []byte{}
	lmB := lmResponse
	ntB := ntResponse
	if isAnonymous {
		lmB = []byte{0}
		ntB = nil
	}

	msg = make([]byte, base)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 3)

	// Offsets must follow the order in which the buffers are appended below:
	// domain, user, host, lm, nt, session key.
	off := base
	putField(msg, 28, domainB, off)
	off += len(domainB)
	putField(msg, 36, userB, off)
	off += len(userB)
	putField(msg, 44, hostB, off)
	off += len(hostB)
	putField(msg, 12, lmB, off)
	off += len(lmB)
	putField(msg, 20, ntB, off)
	off += len(ntB)
	putField(msg, 52, encSessionKey, off)
	off += len(encSessionKey)
	binary.LittleEndian.PutUint32(msg[60:64], respFlags)

	if hasVersion {
		v := []byte{10, 0, 0x61, 0x4a, 0, 0, 0, 15}
		copy(msg[64:72], v)
	}
	// MIC at 72..88 (zero for now if hasMIC)
	msg = append(msg, domainB...)
	msg = append(msg, userB...)
	msg = append(msg, hostB...)
	msg = append(msg, lmB...)
	msg = append(msg, ntB...)
	msg = append(msg, encSessionKey...)

	if hasMIC {
		flat := make([]byte, 0, len(type1Raw)+len(type2Raw)+len(msg))
		flat = append(flat, type1Raw...)
		flat = append(flat, type2Raw...)
		flat = append(flat, msg...)
		mic := hmacMD5(exportedKey, flat)
		copy(msg[72:88], mic[:16])
	}
	return msg, exportedKey, respFlags, nil
}

// ---- NTLM signing (for the SPNEGO mechListMIC sent during SMB login) ----

func ntlmSigningKey(flags uint32, sessionKey []byte) []byte {
	if flags&ntlmNegotiateExtendedSessionSec != 0 {
		return md5Sum(append(append([]byte(nil), sessionKey...), []byte("session key to client-to-server signing key magic constant\x00")...))
	}
	return sessionKey
}

func ntlmSealingKey(flags uint32, sessionKey []byte) []byte {
	if flags&ntlmNegotiateExtendedSessionSec != 0 {
		var k []byte
		if flags&ntlmNegotiate128 != 0 {
			k = sessionKey
		} else if flags&ntlmNegotiate56 != 0 {
			k = sessionKey[:7]
		} else {
			k = sessionKey[:5]
		}
		return md5Sum(append(append([]byte(nil), k...), []byte("session key to client-to-server sealing key magic constant\x00")...))
	}
	if flags&ntlmNegotiate56 != 0 {
		return append(append([]byte(nil), sessionKey[:7]...), 0xa0)
	}
	return append(append([]byte(nil), sessionKey[:5]...), 0xe5, 0x38, 0xb0)
}

func md5Sum(b []byte) []byte {
	s := md5.Sum(b)
	return s[:]
}

func ntlmSign(flags uint32, sessionKey []byte, seq uint32, msg []byte) []byte {
	sig := make([]byte, 16)
	sig[0] = 1
	var seqB [4]byte
	binary.LittleEndian.PutUint32(seqB[:], seq)
	if flags&ntlmNegotiateExtendedSessionSec != 0 {
		sk := ntlmSigningKey(flags, sessionKey)
		mac := hmacMD5(sk, append(append([]byte(nil), seqB[:]...), msg...))[:8]
		if flags&ntlmNegotiateKeyExch != 0 {
			sealkey := ntlmSealingKey(flags, sessionKey)
			mac = rc4Crypt(sealkey, mac)
		}
		copy(sig[4:12], mac)
		binary.LittleEndian.PutUint32(sig[12:16], seq)
	}
	return sig
}
