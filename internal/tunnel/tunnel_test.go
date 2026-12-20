package tunnel

import (
	"bytes"
	"net"
	"testing"
)

func TestPacketMarshalRoundTrip(t *testing.T) {
	inner := []byte{0x45, 0, 0, 20, 1, 2, 3, 4}
	p := &Packet{Type: TypeData, FlowID: 42, Proto: ProtoIPv4, Inner: inner}
	raw := p.Marshal()
	if len(raw) != HeaderLen+len(inner) {
		t.Fatalf("marshal len = %d, want %d", len(raw), HeaderLen+len(inner))
	}
	got, err := UnmarshalPacket(raw)
	if err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Type != p.Type || got.FlowID != p.FlowID || got.Proto != p.Proto {
		t.Fatalf("header mismatch: %+v", got)
	}
	if !bytes.Equal(got.Inner, inner) {
		t.Fatalf("inner mismatch: %v", got.Inner)
	}
}

func TestUnmarshalRejectsBadPackets(t *testing.T) {
	valid := (&Packet{Type: TypeData, Proto: ProtoIPv4, Inner: []byte{1}}).Marshal()

	if _, err := UnmarshalPacket(valid[:2]); err == nil {
		t.Fatal("short packet accepted")
	}
	badMagic := append([]byte(nil), valid...)
	badMagic[0] = 0x00
	if _, err := UnmarshalPacket(badMagic); err == nil {
		t.Fatal("bad magic accepted")
	}
	badType := append([]byte(nil), valid...)
	badType[1] = 99
	if _, err := UnmarshalPacket(badType); err == nil {
		t.Fatal("bad type accepted")
	}
	badProto := append([]byte(nil), valid...)
	badProto[5] = 0xdd
	if _, err := UnmarshalPacket(badProto); err == nil {
		t.Fatal("bad proto accepted")
	}
}

func TestICMPEchoReplyDetection(t *testing.T) {
	client := net.ParseIP("10.0.0.2").To4()
	target := net.ParseIP("1.1.1.1").To4()

	req := BuildICMPEcho(client, target, 0x4242, 7, []byte("hello"))
	if len(req) != 20+8+5 {
		t.Fatalf("request len = %d", len(req))
	}
	if ok, _, _ := IsICMPEchoReply(req, target, client); ok {
		t.Fatal("echo request treated as reply")
	}

	// Превращаем запрос в ответ: тип 8 → 0 и меняем адреса местами
	// (контрольная сумма в тесте не проверяется).
	reply := append([]byte(nil), req...)
	copy(reply[12:16], target)
	copy(reply[16:20], client)
	reply[20] = 0
	ok, id, seq := IsICMPEchoReply(reply, target, client)
	if !ok {
		t.Fatal("valid echo reply not detected")
	}
	if id != 0x4242 || seq != 7 {
		t.Fatalf("id/seq = 0x%04x/%d", id, seq)
	}
	if ok, _, _ := IsICMPEchoReply(reply, client, target); ok {
		t.Fatal("reply with swapped addresses accepted")
	}
}

func TestChecksum(t *testing.T) {
	// Контрольная сумма IPv4-заголовка с нулевым полем checksum
	// должна давать известное значение; проверяем самосогласованность:
	// сумма заголовка с записанной контрольной суммой = 0xffff.
	hdr := []byte{0x45, 0, 0, 20, 0x12, 0x34, 0, 0, 64, 1, 0, 0, 10, 0, 0, 2, 1, 1, 1, 1}
	c := Checksum(hdr)
	hdr[10] = byte(c >> 8)
	hdr[11] = byte(c)
	// После подстановки контрольной суммы её пересчёт даёт 0.
	if got := Checksum(hdr); got != 0 {
		t.Fatalf("checksum verification = 0x%04x, want 0", got)
	}
}
