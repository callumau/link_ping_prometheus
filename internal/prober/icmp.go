package prober

import "encoding/binary"

const (
	icmpv4EchoRequest = 8
	icmpv4EchoReply   = 0
	icmpv6EchoRequest = 128
	icmpv6EchoReply   = 129
)

// icmpChecksum computes the RFC 1071 ones'-complement checksum.
func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// marshalICMPEchoRequest builds an 8-byte ICMP echo header followed by payload.
// The checksum is filled for IPv4; IPv6 uses the kernel-computed checksum (0).
func marshalICMPEchoRequest(dst []byte, isV6 bool, id, seq uint16, payload []byte) []byte {
	total := 8 + len(payload)
	if cap(dst) >= total {
		dst = dst[:total]
	} else {
		dst = make([]byte, total)
	}
	typ := byte(icmpv4EchoRequest)
	if isV6 {
		typ = icmpv6EchoRequest
	}
	dst[0] = typ
	dst[1] = 0
	binary.BigEndian.PutUint16(dst[2:4], 0)
	binary.BigEndian.PutUint16(dst[4:6], id)
	binary.BigEndian.PutUint16(dst[6:8], seq)
	copy(dst[8:], payload)
	if !isV6 {
		binary.BigEndian.PutUint16(dst[2:4], icmpChecksum(dst))
	}
	return dst
}

// parseICMPEchoReply validates an ICMP echo reply and returns its payload. For
// raw IPv4 sockets hasIPv4Header is true and the IP header is stripped first.
func parseICMPEchoReply(pkt []byte, isV6, hasIPv4Header, checkID bool, wantID uint16) ([]byte, bool) {
	if hasIPv4Header {
		if len(pkt) < 20 || pkt[0]>>4 != 4 {
			return nil, false
		}
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl+8 {
			return nil, false
		}
		if pkt[9] != 1 {
			return nil, false
		}
		totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
		if totalLen < ihl+8 || totalLen > len(pkt) {
			return nil, false
		}
		pkt = pkt[ihl:totalLen]
	}
	if len(pkt) < 8 {
		return nil, false
	}
	if !isV6 && icmpChecksum(pkt) != 0 {
		return nil, false
	}
	wantType := byte(icmpv4EchoReply)
	if isV6 {
		wantType = icmpv6EchoReply
	}
	if pkt[0] != wantType || pkt[1] != 0 {
		return nil, false
	}
	if checkID && binary.BigEndian.Uint16(pkt[4:6]) != wantID {
		return nil, false
	}
	return pkt[8:], true
}

// dialICMP is replaceable in tests.
var dialICMP = platformDialICMP
