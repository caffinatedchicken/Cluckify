// Package dns is CLUCKDNS: a small, dependency-free encrypted DNS client
// (DNS over HTTPS, RFC 8484) with caching, used by CLUCKPROXY to resolve host
// names without sending plaintext DNS queries.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// Record types.
const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
	TypeOPT   uint16 = 41
	classIN   uint16 = 1
)

// Response codes.
const (
	RcodeSuccess  = 0
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeRefused  = 5
)

var (
	// ErrNXDomain means the name does not exist.
	ErrNXDomain = errors.New("name does not exist (NXDOMAIN)")
	errShort    = errors.New("dns: message truncated")
)

// normalizeName validates and lower-cases a host name.
func normalizeName(name string) (string, error) {
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" || len(name) > 253 {
		return "", fmt.Errorf("dns: invalid name %q", name)
	}
	for _, l := range strings.Split(name, ".") {
		if l == "" || len(l) > 63 {
			return "", fmt.Errorf("dns: invalid name %q", name)
		}
	}
	return name, nil
}

// BuildQuery encodes a recursive query for name/qtype. The ID is 0 as
// recommended for DoH (RFC 8484 §4.1) so responses are cache-friendly; an
// EDNS(0) OPT record with padding (RFC 7830/8467) hides the name length.
func BuildQuery(name string, qtype uint16) ([]byte, error) {
	name, err := normalizeName(name)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 12, 128)
	binary.BigEndian.PutUint16(b[2:], 0x0100) // RD
	binary.BigEndian.PutUint16(b[4:], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(b[10:], 1)     // ARCOUNT (OPT)
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, qtype)
	b = binary.BigEndian.AppendUint16(b, classIN)

	// OPT RR: root name, type OPT, UDP size 1232, ext-rcode/flags 0, then a
	// padding option bringing the whole message to a multiple of 128 bytes.
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, TypeOPT)
	b = binary.BigEndian.AppendUint16(b, 1232)
	b = append(b, 0, 0, 0, 0)
	rdlenAt := len(b)
	b = append(b, 0, 0)
	pad := 128 - (len(b)+4)%128
	if pad == 128 {
		pad = 0
	}
	b = binary.BigEndian.AppendUint16(b, 12) // option code: Padding
	b = binary.BigEndian.AppendUint16(b, uint16(pad))
	b = append(b, make([]byte, pad)...)
	binary.BigEndian.PutUint16(b[rdlenAt:], uint16(4+pad))
	return b, nil
}

// Answer is the useful part of a response.
type Answer struct {
	Rcode int
	IPs   []net.IP
	TTL   uint32 // minimum TTL of the address records (0 if none)
}

// readName decodes a possibly compressed name starting at off and returns the
// offset just after it in the original position.
func readName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumped := false
	end := 0
	for hops := 0; hops < 64; hops++ {
		if off >= len(msg) {
			return "", 0, errShort
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if !jumped {
				end = off + 1
			}
			return strings.Join(labels, "."), end, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errShort
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			if !jumped {
				end = off + 2
			}
			jumped = true
			if ptr >= len(msg) {
				return "", 0, errShort
			}
			off = ptr
		case l&0xC0 != 0:
			return "", 0, errors.New("dns: bad label")
		default:
			if off+1+l > len(msg) {
				return "", 0, errShort
			}
			labels = append(labels, strings.ToLower(string(msg[off+1:off+1+l])))
			off += 1 + l
		}
	}
	return "", 0, errors.New("dns: compression loop")
}

// ParseResponse extracts addresses of qtype for name, following CNAME chains
// within the answer section.
func ParseResponse(msg []byte, name string, qtype uint16) (Answer, error) {
	var a Answer
	if len(msg) < 12 {
		return a, errShort
	}
	flags := binary.BigEndian.Uint16(msg[2:])
	if flags&0x8000 == 0 {
		return a, errors.New("dns: not a response")
	}
	a.Rcode = int(flags & 0x000F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := readName(msg, off)
		if err != nil {
			return a, err
		}
		off = n + 4
		if off > len(msg) {
			return a, errShort
		}
	}
	want, err := normalizeName(name)
	if err != nil {
		return a, err
	}
	type rr struct {
		name  string
		typ   uint16
		ttl   uint32
		rdata []byte
		rdoff int
	}
	var rrs []rr
	for i := 0; i < an; i++ {
		n, next, err := readName(msg, off)
		if err != nil {
			return a, err
		}
		off = next
		if off+10 > len(msg) {
			return a, errShort
		}
		typ := binary.BigEndian.Uint16(msg[off:])
		ttl := binary.BigEndian.Uint32(msg[off+4:])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8:]))
		off += 10
		if off+rdlen > len(msg) {
			return a, errShort
		}
		rrs = append(rrs, rr{n, typ, ttl, msg[off : off+rdlen], off})
		off += rdlen
	}
	// Follow CNAMEs (bounded).
	target := want
	for hop := 0; hop < 8; hop++ {
		next := ""
		for _, r := range rrs {
			if r.name == target && r.typ == TypeCNAME {
				cn, _, err := readName(msg, r.rdoff)
				if err != nil {
					return a, err
				}
				next = cn
			}
		}
		if next == "" {
			break
		}
		target = next
	}
	for _, r := range rrs {
		if r.name != target || r.typ != qtype {
			continue
		}
		var ip net.IP
		switch {
		case qtype == TypeA && len(r.rdata) == 4:
			ip = net.IP(append([]byte(nil), r.rdata...))
		case qtype == TypeAAAA && len(r.rdata) == 16:
			ip = net.IP(append([]byte(nil), r.rdata...))
		default:
			continue
		}
		a.IPs = append(a.IPs, ip)
		if a.TTL == 0 || r.ttl < a.TTL {
			a.TTL = r.ttl
		}
	}
	return a, nil
}
