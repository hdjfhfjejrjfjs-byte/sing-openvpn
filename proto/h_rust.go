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
	"runtime"
	"sync"
	"time"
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

// =========================================================================
// Reliable Control Channel State Machines (replaces reliable.go)
// =========================================================================

const (
	ReliableSendBufferSize          = 6
	ReliableReceiveBufferSize       = 12
	MaximumAcknowledgmentsPerPacket = 4
	AcknowledgmentSetCapacity       = 8
	InitialRetransmissionTimeout    = 2 * time.Second
	MaximumRetransmissionTimeout    = 60 * time.Second
	RecommendedSenderWakeupPeriod   = 60 * time.Second
	FastRetransmissionACKThreshold  = 3
)

func rsUnpackPacketIDs(raw []byte) []PacketID {
	if len(raw) == 0 {
		return nil
	}
	n := len(raw) / 4
	out := make([]PacketID, n)
	for i := 0; i < n; i++ {
		out[i] = PacketID(binary.LittleEndian.Uint32(raw[i*4 : i*4+4]))
	}
	return out
}

type rsRelOutCore struct {
	h C.uintptr_t
}

func freeRelOutCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_rel_out_free(h)
	}
}

type OutgoingReliableState struct {
	access  sync.Mutex
	core    *rsRelOutCore
	packets map[PacketID]*Packet
}

func NewOutgoingReliableState() *OutgoingReliableState {
	h := C.hiddify_ovpn_rel_out_new()
	core := &rsRelOutCore{h: h}
	runtime.AddCleanup(core, freeRelOutCore, h)
	return &OutgoingReliableState{
		core:    core,
		packets: make(map[PacketID]*Packet, ReliableSendBufferSize),
	}
}

func (s *OutgoingReliableState) InsertOutgoingPacket(
	maximumAcknowledgments int,
	newPacket func(acknowledgmentIDs []PacketID) (*Packet, error),
) (*Packet, error) {
	s.access.Lock()
	defer s.access.Unlock()
	if C.hiddify_ovpn_rel_out_has_capacity(s.core.h) == 0 {
		runtime.KeepAlive(s.core)
		return nil, nil
	}
	acknowledgmentIDs := s.takeAcknowledgmentIDsLocked(maximumAcknowledgments)
	packet, err := newPacket(acknowledgmentIDs)
	if err != nil {
		s.returnAcknowledgmentIDsLocked(acknowledgmentIDs)
		return nil, err
	}
	C.hiddify_ovpn_rel_out_insert(s.core.h, C.uint32_t(packet.ID))
	runtime.KeepAlive(s.core)
	s.packets[packet.ID] = packet
	return packet, nil
}

func (s *OutgoingReliableState) OnIncomingPacket(packet *Packet) {
	s.access.Lock()
	defer s.access.Unlock()
	var ackPtr *C.uint32_t
	var acks []uint32
	if len(packet.AcknowledgmentIDs) > 0 {
		acks = make([]uint32, len(packet.AcknowledgmentIDs))
		for i, id := range packet.AcknowledgmentIDs {
			acks[i] = uint32(id)
		}
		ackPtr = (*C.uint32_t)(unsafe.Pointer(&acks[0]))
	}
	var outRemoved C.HiddifyBuf
	C.hiddify_ovpn_rel_out_on_incoming(
		s.core.h,
		C.uint8_t(packet.Opcode),
		C.uint32_t(packet.ID),
		ackPtr,
		C.size_t(len(acks)),
		&outRemoved,
	)
	runtime.KeepAlive(s.core)
	for _, id := range rsUnpackPacketIDs(rsTakeBytes(outRemoved)) {
		delete(s.packets, id)
	}
}

func (s *OutgoingReliableState) PendingAcknowledgmentCount() int {
	s.access.Lock()
	defer s.access.Unlock()
	n := int(C.hiddify_ovpn_rel_out_pending_ack_count(s.core.h))
	runtime.KeepAlive(s.core)
	return n
}

func (s *OutgoingReliableState) TakeAcknowledgmentIDs(maximumCount int) []PacketID {
	s.access.Lock()
	defer s.access.Unlock()
	return s.takeAcknowledgmentIDsLocked(maximumCount)
}

func (s *OutgoingReliableState) ReturnAcknowledgmentIDs(acknowledgmentIDs []PacketID) {
	s.access.Lock()
	defer s.access.Unlock()
	s.returnAcknowledgmentIDsLocked(acknowledgmentIDs)
}

func (s *OutgoingReliableState) takeAcknowledgmentIDsLocked(maximumCount int) []PacketID {
	if maximumCount <= 0 {
		return nil
	}
	var outAcks C.HiddifyBuf
	C.hiddify_ovpn_rel_out_take_acks(s.core.h, C.size_t(maximumCount), &outAcks)
	runtime.KeepAlive(s.core)
	return rsUnpackPacketIDs(rsTakeBytes(outAcks))
}

func (s *OutgoingReliableState) returnAcknowledgmentIDsLocked(acknowledgmentIDs []PacketID) {
	if len(acknowledgmentIDs) == 0 {
		return
	}
	acks := make([]uint32, len(acknowledgmentIDs))
	for i, id := range acknowledgmentIDs {
		acks[i] = uint32(id)
	}
	C.hiddify_ovpn_rel_out_return_acks(
		s.core.h,
		(*C.uint32_t)(unsafe.Pointer(&acks[0])),
		C.size_t(len(acks)),
	)
	runtime.KeepAlive(s.core)
}

func (s *OutgoingReliableState) HasInFlightPackets() bool {
	s.access.Lock()
	defer s.access.Unlock()
	ok := C.hiddify_ovpn_rel_out_has_in_flight(s.core.h) != 0
	runtime.KeepAlive(s.core)
	return ok
}

func (s *OutgoingReliableState) PacketsReadyToSend(now time.Time) []*Packet {
	s.access.Lock()
	defer s.access.Unlock()
	var outIDs C.HiddifyBuf
	C.hiddify_ovpn_rel_out_packets_ready(s.core.h, C.int64_t(now.UnixNano()), &outIDs)
	runtime.KeepAlive(s.core)
	ids := rsUnpackPacketIDs(rsTakeBytes(outIDs))
	if len(ids) == 0 {
		return nil
	}
	ready := make([]*Packet, 0, len(ids))
	for _, id := range ids {
		if pkt, ok := s.packets[id]; ok {
			ready = append(ready, pkt)
		}
	}
	return ready
}

type rsRelInCore struct {
	h C.uintptr_t
}

func freeRelInCore(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_rel_in_free(h)
	}
}

type IncomingReliableState struct {
	access  sync.Mutex
	core    *rsRelInCore
	packets map[PacketID]*Packet
}

func NewIncomingReliableState() *IncomingReliableState {
	h := C.hiddify_ovpn_rel_in_new()
	core := &rsRelInCore{h: h}
	runtime.AddCleanup(core, freeRelInCore, h)
	return &IncomingReliableState{
		core:    core,
		packets: make(map[PacketID]*Packet, ReliableReceiveBufferSize),
	}
}

func (s *IncomingReliableState) TryInsertIncomingPacket(packet *Packet) bool {
	s.access.Lock()
	defer s.access.Unlock()
	ok := C.hiddify_ovpn_rel_in_try_insert(s.core.h, C.uint32_t(packet.ID)) != 0
	runtime.KeepAlive(s.core)
	if !ok {
		return false
	}
	s.packets[packet.ID] = packet
	return true
}

func (s *IncomingReliableState) NextOrderedSequence() []*Packet {
	s.access.Lock()
	defer s.access.Unlock()
	var outIDs C.HiddifyBuf
	C.hiddify_ovpn_rel_in_next_ordered(s.core.h, &outIDs)
	runtime.KeepAlive(s.core)
	ids := rsUnpackPacketIDs(rsTakeBytes(outIDs))
	if len(ids) == 0 {
		return nil
	}
	ready := make([]*Packet, 0, len(ids))
	for _, id := range ids {
		if pkt, ok := s.packets[id]; ok {
			delete(s.packets, id)
			ready = append(ready, pkt)
		}
	}
	return ready
}
