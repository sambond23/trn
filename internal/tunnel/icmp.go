package tunnel

import (
	"encoding/binary"
	"net"
)

// BuildICMPEcho собирает IPv4 + ICMP echo request (src → dst).
// Используется самопроверками шлюза и туннеля.
func BuildICMPEcho(src, dst net.IP, id, seq uint16, payload []byte) []byte {
	icmp := make([]byte, 8+len(payload))
	icmp[0] = 8 // echo request
	icmp[1] = 0
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], Checksum(icmp))

	ip := make([]byte, 20+len(icmp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	ip[8] = 64
	ip[9] = 1 // ICMP
	copy(ip[12:16], src.To4())
	copy(ip[16:20], dst.To4())
	binary.BigEndian.PutUint16(ip[10:12], Checksum(ip[:20]))
	copy(ip[20:], icmp)
	return ip
}

// Checksum — стандартная интернет-контрольная сумма (RFC 1071).
func Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ParseIPv4 разбирает минимальный IPv4-заголовок: src, dst, protocol и
// полезную нагрузку. ok=false, если пакет не IPv4 или обрезан.
func ParseIPv4(pkt []byte) (src, dst net.IP, proto byte, payload []byte, ok bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return nil, nil, 0, nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return nil, nil, 0, nil, false
	}
	return net.IP(pkt[12:16]), net.IP(pkt[16:20]), pkt[9], pkt[ihl:], true
}

// IsICMPEchoReply проверяет, что пакет — ICMP echo reply от wantSrc к wantDst.
func IsICMPEchoReply(pkt []byte, wantSrc, wantDst net.IP) (bool, uint16, uint16) {
	src, dst, proto, icmp, ok := ParseIPv4(pkt)
	if !ok || proto != 1 || len(icmp) < 8 {
		return false, 0, 0
	}
	if !src.Equal(wantSrc) || !dst.Equal(wantDst) || icmp[0] != 0 {
		return false, 0, 0
	}
	return true, binary.BigEndian.Uint16(icmp[4:6]), binary.BigEndian.Uint16(icmp[6:8])
}
