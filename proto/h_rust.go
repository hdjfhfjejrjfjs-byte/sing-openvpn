package proto

/*
#cgo CFLAGS: -I${SRCDIR}/../../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"bytes"
	"encoding/binary"
	"unsafe"

	E "github.com/sagernet/sing/common/exceptions"
)

type Opcode uint8

const (
	OpcodeControlHardResetClientV1 Opcode = iota + 1
	OpcodeControlHardResetServerV1
	OpcodeControlSoftResetV1
	OpcodeControlV1
	OpcodeAcknowledgmentV1
	OpcodeDataV1
	OpcodeControlHardResetClientV2
	OpcodeControlHardResetServerV2
	OpcodeDataV2
	OpcodeControlHardResetClientV3
	OpcodeControlWKCv1
)

func (o Opcode) String() string {
	switch o {
	case OpcodeControlHardResetClientV1:
		return "P_CONTROL_HARD_RESET_CLIENT_V1"
	case OpcodeControlHardResetServerV1:
		return "P_CONTROL_HARD_RESET_SERVER_V1"
	case OpcodeControlSoftResetV1:
		return "P_CONTROL_SOFT_RESET_V1"
	case OpcodeControlV1:
		return "P_CONTROL_V1"
	case OpcodeAcknowledgmentV1:
		return "P_ACK_V1"
	case OpcodeDataV1:
		return "P_DATA_V1"
	case OpcodeControlHardResetClientV2:
		return "P_CONTROL_HARD_RESET_CLIENT_V2"
	case OpcodeControlHardResetServerV2:
		return "P_CONTROL_HARD_RESET_SERVER_V2"
	case OpcodeDataV2:
		return "P_DATA_V2"
	case OpcodeControlHardResetClientV3:
		return "P_CONTROL_HARD_RESET_CLIENT_V3"
	case OpcodeControlWKCv1:
		return "P_CONTROL_WKC_V1"
	default:
		return "P_UNKNOWN"
	}
}

func (o Opcode) IsControl() bool {
	switch o {
	case OpcodeControlHardResetClientV1,
		OpcodeControlHardResetServerV1,
		OpcodeControlSoftResetV1,
		OpcodeControlV1,
		OpcodeControlHardResetClientV2,
		OpcodeControlHardResetServerV2,
		OpcodeControlHardResetClientV3,
		OpcodeControlWKCv1:
		return true
	default:
		return false
	}
}

func (o Opcode) IsData() bool {
	switch o {
	case OpcodeDataV1, OpcodeDataV2:
		return true
	default:
		return false
	}
}

const (
	SessionIDLength = 8
	PacketIDLength  = 4
)

type (
	SessionID [SessionIDLength]byte
	PacketID  uint32
	PeerID    [3]byte
)

type Packet struct {
	Opcode            Opcode
	KeyID             uint8
	PeerID            PeerID
	LocalSessionID    SessionID
	AcknowledgmentIDs []PacketID
	RemoteSessionID   SessionID
	ID                PacketID
	Payload           []byte
}

var (
	ErrPacketTooShort  = E.New("packet too short")
	ErrPacketParse     = E.New("packet parse error")
	ErrPacketSerialize = E.New("packet serialize error")
)

func NewPacket(opcode Opcode, keyID uint8, payload []byte) *Packet {
	return &Packet{
		Opcode:            opcode,
		KeyID:             keyID,
		AcknowledgmentIDs: nil,
		Payload:           bytes.Clone(payload),
	}
}

func rsTakeBytes(b C.HiddifyBuf) []byte {
	if b.ptr == nil || b.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(b)
	return C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
}

func ParsePacket(rawPacket []byte) (*Packet, error) {
	if len(rawPacket) < 1 {
		return nil, ErrPacketTooShort
	}
	var cPkt C.COvpnParsedPacket
	var cErr C.HiddifyBuf
	rc := C.hiddify_ovpn_packet_parse(
		(*C.uint8_t)(unsafe.Pointer(&rawPacket[0])),
		C.size_t(len(rawPacket)),
		&cPkt,
		&cErr,
	)
	if rc != 0 {
		msg := string(rsTakeBytes(cErr))
		if rc == 1 {
			return nil, ErrPacketTooShort
		}
		return nil, E.Extend(ErrPacketParse, msg)
	}
	pkt := &Packet{
		Opcode: Opcode(cPkt.opcode),
		KeyID:  uint8(cPkt.key_id),
		ID:     PacketID(cPkt.packet_id),
	}
	for i := 0; i < 3; i++ {
		pkt.PeerID[i] = byte(cPkt.peer_id[i])
	}
	for i := 0; i < 8; i++ {
		pkt.LocalSessionID[i] = byte(cPkt.local_session_id[i])
		pkt.RemoteSessionID[i] = byte(cPkt.remote_session_id[i])
	}
	ackRaw := rsTakeBytes(cPkt.ack_ids)
	if len(ackRaw) > 0 {
		n := len(ackRaw) / 4
		pkt.AcknowledgmentIDs = make([]PacketID, n)
		for i := 0; i < n; i++ {
			pkt.AcknowledgmentIDs[i] = PacketID(binary.LittleEndian.Uint32(ackRaw[i*4 : i*4+4]))
		}
	} else if pkt.Opcode.IsControl() || pkt.Opcode == OpcodeAcknowledgmentV1 {
		pkt.AcknowledgmentIDs = make([]PacketID, 0)
	}
	off := int(cPkt.payload_offset)
	plen := int(cPkt.payload_len)
	if plen > 0 {
		pkt.Payload = append([]byte(nil), rawPacket[off:off+plen]...)
	}
	return pkt, nil
}

func ParsePacketView(rawPacket []byte) (*Packet, error) {
	if len(rawPacket) < 1 {
		return nil, ErrPacketTooShort
	}
	opcode := Opcode(rawPacket[0] >> 3)
	if !opcode.IsData() {
		return ParsePacket(rawPacket)
	}
	packet := &Packet{
		Opcode: opcode,
		KeyID:  rawPacket[0] & 0x07,
	}
	packetBody := rawPacket[1:]
	if opcode == OpcodeDataV2 {
		if len(packetBody) < 3 {
			return nil, ErrPacketTooShort
		}
		copy(packet.PeerID[:], packetBody[:3])
		packetBody = packetBody[3:]
	}
	packet.Payload = packetBody
	return packet, nil
}

func (p *Packet) Bytes() ([]byte, error) {
	var ackPtr *C.uint32_t
	var acks []uint32
	if len(p.AcknowledgmentIDs) > 0 {
		acks = make([]uint32, len(p.AcknowledgmentIDs))
		for i, id := range p.AcknowledgmentIDs {
			acks[i] = uint32(id)
		}
		ackPtr = (*C.uint32_t)(unsafe.Pointer(&acks[0]))
	}
	var payloadPtr *C.uint8_t
	if len(p.Payload) > 0 {
		payloadPtr = (*C.uint8_t)(unsafe.Pointer(&p.Payload[0]))
	}
	var outBuf, outErr C.HiddifyBuf
	rc := C.hiddify_ovpn_packet_serialize(
		C.uint8_t(p.Opcode),
		C.uint8_t(p.KeyID),
		(*C.uint8_t)(unsafe.Pointer(&p.PeerID[0])),
		(*C.uint8_t)(unsafe.Pointer(&p.LocalSessionID[0])),
		ackPtr,
		C.size_t(len(acks)),
		(*C.uint8_t)(unsafe.Pointer(&p.RemoteSessionID[0])),
		C.uint32_t(p.ID),
		payloadPtr,
		C.size_t(len(p.Payload)),
		&outBuf,
		&outErr,
	)
	if rc != 0 {
		return nil, E.Extend(ErrPacketSerialize, string(rsTakeBytes(outErr)))
	}
	res := rsTakeBytes(outBuf)
	if res == nil {
		return []byte{}, nil
	}
	return res, nil
}
