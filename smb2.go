package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	smb2Negotiate    = 0x0000
	smb2SessionSetup = 0x0001
	smb2TreeConnect  = 0x0003
	smb2Create       = 0x0005
	smb2Read         = 0x0008
	smb2Write        = 0x0009

	statusSuccess                = 0x00000000
	statusPending                = 0x00000103
	statusMoreProcessingRequired = 0xc0000016
	statusEndOfFile              = 0xc0000016 // placeholder overwritten below (see smbStatusError)
	smbFlagSigned                = 0x00000008
)

type smbStatusError struct {
	Status uint32
}

func (e *smbStatusError) Error() string {
	return fmt.Sprintf("SMB status 0x%08x", e.Status)
}

type smbResponse struct {
	Status    uint32
	Command   uint16
	TreeID    uint32
	SessionID uint64
	Data      []byte
	Raw       []byte
}

type SMB2Client struct {
	conn      net.Conn
	msgID     uint64
	sessionID uint64
	treeID    uint32
	fileID    [16]byte

	serverName string
	dialect    uint16
	maxRead    uint32
	maxWrite   uint32
	maxXact    uint32

	signingRequired bool
	signingActive   bool
	signingKey      []byte
	sessionKey      []byte

	ioTimeout time.Duration
	deadline  time.Time
}

func splitSMBTarget(server, defaultPort string) (host, addr string) {
	if h, p, err := net.SplitHostPort(server); err == nil {
		return h, net.JoinHostPort(h, p)
	}
	if strings.HasPrefix(server, "[") && strings.HasSuffix(server, "]") {
		server = server[1 : len(server)-1]
	}
	return server, net.JoinHostPort(server, defaultPort)
}

func (c *SMB2Client) setDeadline() {
	timeout := c.ioTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	d := time.Now().Add(timeout)
	if !c.deadline.IsZero() && c.deadline.Before(d) {
		d = c.deadline
	}
	c.conn.SetDeadline(d)
}

func dialSMB(server string, user, password, domain string) (*SMB2Client, error) {
	return dialSMBTimeout(server, user, password, domain, 30*time.Second)
}

func dialSMBTimeout(server string, user, password, domain string, timeout time.Duration) (*SMB2Client, error) {
	return dialSMBDeadline(server, user, password, domain, timeout, time.Time{})
}

// dialSMBDeadline dials and authenticates an SMB session. timeout applies to
// each individual I/O operation; overall, when non-zero, caps the entire
// connection lifetime (used by scan probes).
func dialSMBDeadline(server string, user, password, domain string, timeout time.Duration, overall time.Time) (*SMB2Client, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	host, addr := splitSMBTarget(server, "445")
	dialer := net.Dialer{Timeout: timeout}
	c, err := dialer.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	cl := &SMB2Client{
		conn:       c,
		serverName: host,
		ioTimeout:  timeout,
		deadline:   overall,
	}
	if err := cl.negotiate(); err != nil {
		c.Close()
		return nil, err
	}
	if err := cl.sessionSetup(user, password, domain); err != nil {
		c.Close()
		return nil, err
	}
	if err := cl.treeConnect(`\\` + host + `\IPC$`); err != nil {
		c.Close()
		return nil, err
	}
	if err := cl.openPipe("svcctl"); err != nil {
		c.Close()
		return nil, err
	}
	return cl, nil
}

func (c *SMB2Client) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func putU16(b []byte, off int, v uint16) { binary.LittleEndian.PutUint16(b[off:off+2], v) }
func putU32(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:off+4], v) }
func putU64(b []byte, off int, v uint64) { binary.LittleEndian.PutUint64(b[off:off+8], v) }
func getU16(b []byte, off int) uint16    { return binary.LittleEndian.Uint16(b[off : off+2]) }
func getU32(b []byte, off int) uint32    { return binary.LittleEndian.Uint32(b[off : off+4]) }
func getU64(b []byte, off int) uint64    { return binary.LittleEndian.Uint64(b[off : off+8]) }

func (c *SMB2Client) readFrame() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n <= 0 || n > 16*1024*1024 {
		return nil, fmt.Errorf("bad SMB frame length %d (hdr %x)", n, hdr)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *SMB2Client) writeFrame(pkt []byte) error {
	frame := make([]byte, 4+len(pkt))
	frame[0] = 0
	frame[1] = byte(len(pkt) >> 16)
	frame[2] = byte(len(pkt) >> 8)
	frame[3] = byte(len(pkt))
	copy(frame[4:], pkt)
	_, err := c.conn.Write(frame)
	return err
}

func (c *SMB2Client) exchange(cmd uint16, treeID uint32, sessionID uint64, data []byte) (*smbResponse, error) {
	c.setDeadline()
	msg := make([]byte, 64+len(data))
	copy(msg[0:4], []byte{0xfe, 'S', 'M', 'B'})
	putU16(msg, 4, 64)
	putU16(msg, 6, 1) // CreditCharge
	// status/channel seq = 0
	putU16(msg, 12, cmd)
	putU16(msg, 14, 1) // CreditRequest
	flags := uint32(0)
	if c.signingActive && c.signingKey != nil {
		flags |= smbFlagSigned
	}
	putU32(msg, 16, flags)
	// NextCommand 0
	putU64(msg, 24, c.msgID)
	c.msgID++
	// Reserved/ProcessId 0
	putU32(msg, 36, treeID)
	putU64(msg, 40, sessionID)
	copy(msg[64:], data)

	if c.signingActive && c.signingKey != nil {
		mac := hmac.New(sha256.New, c.signingKey)
		mac.Write(msg)
		copy(msg[48:64], mac.Sum(nil)[:16])
	}
	if err := c.writeFrame(msg); err != nil {
		return nil, err
	}

	for {
		raw, err := c.readFrame()
		if err != nil {
			return nil, err
		}
		if len(raw) < 64 || !bytes.Equal(raw[:4], []byte{0xfe, 'S', 'M', 'B'}) {
			return nil, errors.New("not an SMB2 response")
		}
		resp := &smbResponse{
			Status:    getU32(raw, 8),
			Command:   getU16(raw, 12),
			TreeID:    getU32(raw, 36),
			SessionID: getU64(raw, 40),
			Data:      raw[64:],
			Raw:       raw,
		}
		if resp.Status == statusPending {
			continue
		}
		if resp.Status != statusSuccess && resp.Status != statusMoreProcessingRequired {
			return resp, &smbStatusError{Status: resp.Status}
		}
		return resp, nil
	}
}

func (c *SMB2Client) negotiate() error {
	dialects := []uint16{0x0202, 0x0210}
	data := make([]byte, 36+2*len(dialects))
	putU16(data, 0, 36)
	putU16(data, 2, uint16(len(dialects)))
	putU16(data, 4, 0x0001) // signing enabled
	putU16(data, 6, 0)
	putU32(data, 8, 0) // capabilities
	copy(data[12:28], randomBytes(16))
	// ClientStartTime 8 bytes zero
	for i, d := range dialects {
		putU16(data, 36+2*i, d)
	}
	resp, err := c.exchange(smb2Negotiate, 0, 0, data)
	if err != nil {
		return fmt.Errorf("SMB2 negotiate: %w", err)
	}
	d := resp.Data
	if len(d) < 64 {
		return errors.New("short SMB2 negotiate response")
	}
	secMode := getU16(d, 2)
	c.dialect = getU16(d, 4)
	c.maxXact = getU32(d, 28)
	c.maxRead = getU32(d, 32)
	c.maxWrite = getU32(d, 36)
	if c.dialect == 0x0311 {
		return errors.New("server selected SMB 3.1.1 which is not supported by this minimal client")
	}
	if secMode&0x0002 != 0 {
		c.signingRequired = true
	}
	if c.maxRead == 0 || c.maxRead > 0x100000 {
		c.maxRead = 0x100000
	}
	if c.maxWrite == 0 || c.maxWrite > 0x100000 {
		c.maxWrite = 0x100000
	}
	return nil
}

func (c *SMB2Client) sessionSetup(user, password, domain string) error {
	type1Raw := buildNTLMType1(true)
	type1Flags := getU32(type1Raw, 12)
	spnegoInit := buildNegTokenInit(type1Raw)

	req := make([]byte, 24+len(spnegoInit))
	putU16(req, 0, 25)
	// Flags (byte 2) = 0, SecurityMode (byte 3) = signing enabled
	req[3] = 1
	// Capabilities (4:8), Channel (8:12) = 0
	putU16(req, 12, 88) // SecurityBufferOffset = 64 + 24
	putU16(req, 14, uint16(len(spnegoInit)))
	// PreviousSessionId (16:24) = 0
	copy(req[24:], spnegoInit)

	resp, err := c.exchange(smb2SessionSetup, 0, 0, req)
	if err != nil {
		return fmt.Errorf("SMB2 session setup (1): %w", err)
	}
	if resp.Status != statusMoreProcessingRequired {
		return fmt.Errorf("unexpected SMB2 session setup status 0x%08x (expected MORE_PROCESSING_REQUIRED)", resp.Status)
	}
	sessionID := resp.SessionID
	secOff := int(getU16(resp.Data, 4))
	secLen := int(getU16(resp.Data, 6))
	if secOff+secLen > len(resp.Raw) {
		return errors.New("SMB2 session setup response security buffer out of range")
	}
	spnegoResp := resp.Raw[secOff : secOff+secLen]
	token2, err := parseNegTokenResp(spnegoResp)
	if err != nil {
		return fmt.Errorf("parse SPNEGO response: %w", err)
	}
	ch, err := parseNTLMChallenge(token2)
	if err != nil {
		return fmt.Errorf("parse NTLM challenge: %w", err)
	}

	type3, exportedKey, respFlags, err := buildNTLMType3(type1Flags, type1Raw, ch, ch.Raw, user, password, domain, true, true)
	if err != nil {
		return err
	}
	mic := ntlmSign(respFlags, exportedKey, 0, mechTypesDER())
	spnegoResp2 := buildNegTokenResp(type3, mic)

	req2 := make([]byte, 24+len(spnegoResp2))
	putU16(req2, 0, 25)
	req2[3] = 1
	putU16(req2, 12, 88)
	putU16(req2, 14, uint16(len(spnegoResp2)))
	copy(req2[24:], spnegoResp2)

	resp2, err := c.exchange(smb2SessionSetup, 0, sessionID, req2)
	if err != nil {
		return fmt.Errorf("SMB2 session setup (2): %w", err)
	}
	if resp2.Status != statusSuccess {
		return fmt.Errorf("SMB2 session setup failed: 0x%08x", resp2.Status)
	}
	c.sessionID = resp2.SessionID
	c.sessionKey = exportedKey
	if c.signingRequired {
		c.signingActive = true
		// SMB 2.1: signing key is the session key (HMAC-SHA256).
		c.signingKey = exportedKey
	}
	return nil
}

func (c *SMB2Client) treeConnect(path string) error {
	p := utf16le(path)
	req := make([]byte, 8+len(p))
	putU16(req, 0, 9)
	putU16(req, 2, 0)
	putU16(req, 4, 72) // PathOffset = 64 + 8
	putU16(req, 6, uint16(len(p)))
	copy(req[8:], p)
	resp, err := c.exchange(smb2TreeConnect, 0, c.sessionID, req)
	if err != nil {
		return fmt.Errorf("SMB2 tree connect: %w", err)
	}
	c.treeID = resp.TreeID
	return nil
}

func (c *SMB2Client) openPipe(name string) error {
	n := utf16le(name)
	req := make([]byte, 56+len(n))
	putU16(req, 0, 57) // StructureSize
	// SecurityFlags 0, RequestedOplockLevel 0
	putU32(req, 4, 2)     // ImpersonationLevel = Impersonation
	putU32(req, 24, 3)    // DesiredAccess = FILE_READ_DATA | FILE_WRITE_DATA
	putU32(req, 28, 0x80) // FileAttributes = NORMAL
	putU32(req, 32, 1)    // ShareAccess = FILE_SHARE_READ
	putU32(req, 36, 1)    // CreateDisposition = FILE_OPEN
	putU32(req, 40, 0x40) // CreateOptions = FILE_NON_DIRECTORY_FILE
	putU16(req, 44, 120)  // NameOffset = 64 + 56
	putU16(req, 46, uint16(len(n)))
	// CreateContextsOffset/Length = 0
	copy(req[56:], n)

	resp, err := c.exchange(smb2Create, c.treeID, c.sessionID, req)
	if err != nil {
		return fmt.Errorf("SMB2 create %s: %w", name, err)
	}
	if len(resp.Data) < 80 {
		return errors.New("short SMB2 create response")
	}
	copy(c.fileID[:], resp.Data[64:80])
	return nil
}

func (c *SMB2Client) writePipe(data []byte) error {
	off := 0
	for off < len(data) {
		chunk := data[off:]
		if len(chunk) > int(c.maxWrite) {
			chunk = chunk[:c.maxWrite]
		}
		req := make([]byte, 48+len(chunk))
		putU16(req, 0, 49)
		putU16(req, 2, 112) // DataOffset = 64 + 48
		putU32(req, 4, uint32(len(chunk)))
		putU64(req, 8, 0) // Offset
		copy(req[16:32], c.fileID[:])
		// Channel, RemainingBytes, WriteChannelInfoOffset/Length, Flags all zero
		copy(req[48:], chunk)
		resp, err := c.exchange(smb2Write, c.treeID, c.sessionID, req)
		if err != nil {
			return fmt.Errorf("SMB2 write: %w", err)
		}
		if len(resp.Data) < 8 {
			return errors.New("short SMB2 write response")
		}
		n := int(getU32(resp.Data, 4))
		if n <= 0 {
			return errors.New("SMB2 write wrote 0 bytes")
		}
		off += n
		if n < len(chunk) {
			// Continue with the remainder (pipe offset semantics are message based).
			continue
		}
	}
	return nil
}

func (c *SMB2Client) readPipe() ([]byte, error) {
	var out []byte
	for {
		want := c.maxRead
		if want > 65536 {
			want = 65536
		}
		req := make([]byte, 49)
		putU16(req, 0, 49)
		req[2] = 0x50 // Padding
		putU32(req, 4, want)
		putU64(req, 8, 0)
		copy(req[16:32], c.fileID[:])
		req[48] = 0x30 // 1-byte buffer placeholder, as in impacket
		resp, err := c.exchange(smb2Read, c.treeID, c.sessionID, req)
		if err != nil {
			return nil, fmt.Errorf("SMB2 read: %w", err)
		}
		d := resp.Data
		if len(d) < 16 {
			return nil, errors.New("short SMB2 read response")
		}
		dataOff := int(d[2])
		dataLen := int(getU32(d, 4))
		dataRem := int(getU32(d, 8))
		if dataOff+dataLen > len(resp.Raw) {
			return nil, errors.New("SMB2 read data out of range")
		}
		out = append(out, resp.Raw[dataOff:dataOff+dataLen]...)
		if dataRem == 0 || dataLen == 0 {
			return out, nil
		}
	}
}
