package openvpn

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust/include
#include "hiddify_rs.h"
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing-openvpn/proto"
	"github.com/sagernet/sing/common/buf"
)

const (
	rsOvpnCodecAead   C.uint8_t = 1
	rsOvpnCodecCbc    C.uint8_t = 2
	rsOvpnCodecStream C.uint8_t = 3

	rsOvpnDecodeStatusOK         byte = 0
	rsOvpnDecodeStatusIncomplete byte = 1
	rsOvpnDecodeStatusDecodeErr  byte = 2
	rsOvpnDecodeStatusFramingErr byte = 3
)

func rsDataCodecInfo(codec dataCodec) (C.uint8_t, C.uintptr_t, *sync.Mutex, any, bool) {
	switch c := codec.(type) {
	case *tlsGCMDataCodec:
		if c != nil && c.core != nil {
			return rsOvpnCodecAead, c.core.h, &c.recvAccess, c.core, true
		}
	case *rsCbcDataCodec:
		if c != nil && c.core != nil {
			return rsOvpnCodecCbc, c.core.h, &c.recvAccess, c.core, true
		}
	case *rsStreamDataCodec:
		if c != nil && c.core != nil {
			return rsOvpnCodecStream, c.core.h, &c.recvAccess, c.core, true
		}
	}
	return 0, 0, nil, nil, false
}

// rsEncodeOutgoingPackets encodes an entire prepared OpenVPN batch in one FFI call.
// Returns (encodedPackets, lastEncodedPacket, completedPayloads, usedRust, err).
func rsEncodeOutgoingPackets(
	sendCodec dataCodec,
	outgoingOpcode proto.Opcode,
	currentKeyID uint8,
	aadPrefix []byte,
	dataPacketIDs []proto.PacketID,
	preparedPayloads [][][]byte,
	preparedPacketCount int,
) ([]tlsOutgoingDataPacket, []int, int, bool, error) {
	kind, handle, _, keep, ok := rsDataCodecInfo(sendCodec)
	if !ok || preparedPacketCount == 0 {
		return nil, nil, 0, false, nil
	}

	pids := make([]C.uint32_t, 0, preparedPacketCount)
	totalPacked := 0
	for _, group := range preparedPayloads {
		for _, p := range group {
			totalPacked += 4 + len(p)
		}
	}
	packed := make([]byte, 0, totalPacked)
	lastEncodedPacket := make([]int, len(preparedPayloads))
	for i := range lastEncodedPacket {
		lastEncodedPacket[i] = -1
	}

	idx := 0
	for i, group := range preparedPayloads {
		for _, p := range group {
			pids = append(pids, C.uint32_t(dataPacketIDs[idx]))
			var lb [4]byte
			binary.LittleEndian.PutUint32(lb[:], uint32(len(p)))
			packed = append(packed, lb[:]...)
			packed = append(packed, p...)
			lastEncodedPacket[i] = idx
			idx++
		}
	}

	ap, al := rsBytesPtr(aadPrefix)
	pp, pl := rsBytesPtr(packed)
	var outPacked, outErr C.HiddifyBuf
	rc := C.hiddify_ovpn_pipeline_encode_batch(
		kind,
		handle,
		C.uint8_t(outgoingOpcode),
		C.uint8_t(currentKeyID),
		ap, al,
		&pids[0],
		C.size_t(len(pids)),
		pp, pl,
		&outPacked,
		&outErr,
	)
	runtime.KeepAlive(keep)
	runtime.KeepAlive(pids)
	runtime.KeepAlive(packed)
	runtime.KeepAlive(aadPrefix)
	if rc != 0 {
		return nil, lastEncodedPacket, 0, true, rsTakeError(outErr, "openvpn pipeline encode failed")
	}
	raw := rsTakeBytes(outPacked)
	if len(raw) < 4 {
		return nil, lastEncodedPacket, 0, true, errors.New("openvpn pipeline: truncated encode output")
	}
	count := int(binary.LittleEndian.Uint32(raw[:4]))
	out := make([]tlsOutgoingDataPacket, 0, count)
	off := 4
	for i := 0; i < count; i++ {
		if off+12 > len(raw) {
			return nil, lastEncodedPacket, 0, true, errors.New("openvpn pipeline: truncated encode entry")
		}
		wireLen := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		pktID := binary.LittleEndian.Uint32(raw[off+4 : off+8])
		aeadBytes := int(binary.LittleEndian.Uint32(raw[off+8 : off+12]))
		off += 12
		if off+wireLen > len(raw) {
			return nil, lastEncodedPacket, 0, true, errors.New("openvpn pipeline: truncated wire bytes")
		}
		wire := make([]byte, wireLen)
		copy(wire, raw[off:off+wireLen])
		off += wireLen
		out = append(out, tlsOutgoingDataPacket{
			rawPayload:     wire,
			packetID:       pktID,
			aeadBlockBytes: aeadBytes,
			accountedBytes: wireLen,
		})
	}
	return out, lastEncodedPacket, len(preparedPayloads), true, nil
}

// rsEncodeOutgoingBuffers encodes an entire prepared buffer batch in one FFI call
// and releases the input prepared buffers on both success and error.
func rsEncodeOutgoingBuffers(
	sendCodec dataCodec,
	outgoingOpcode proto.Opcode,
	currentKeyID uint8,
	aadPrefix []byte,
	dataPacketIDs []proto.PacketID,
	preparedPayloads [][]*buf.Buffer,
	preparedPacketCount int,
) ([]tlsOutgoingDataBuffer, []int, bool, error) {
	kind, handle, _, keep, ok := rsDataCodecInfo(sendCodec)
	if !ok || preparedPacketCount == 0 {
		return nil, nil, false, nil
	}

	pids := make([]C.uint32_t, 0, preparedPacketCount)
	totalPacked := 0
	for _, group := range preparedPayloads {
		for _, p := range group {
			totalPacked += 4 + p.Len()
		}
	}
	packed := make([]byte, 0, totalPacked)
	lastEncodedPacket := make([]int, len(preparedPayloads))
	for i := range lastEncodedPacket {
		lastEncodedPacket[i] = -1
	}

	idx := 0
	for i, group := range preparedPayloads {
		for _, p := range group {
			pids = append(pids, C.uint32_t(dataPacketIDs[idx]))
			b := p.Bytes()
			var lb [4]byte
			binary.LittleEndian.PutUint32(lb[:], uint32(len(b)))
			packed = append(packed, lb[:]...)
			packed = append(packed, b...)
			lastEncodedPacket[i] = idx
			idx++
		}
		buf.ReleaseMulti(group)
	}

	ap, al := rsBytesPtr(aadPrefix)
	pp, pl := rsBytesPtr(packed)
	var outPacked, outErr C.HiddifyBuf
	rc := C.hiddify_ovpn_pipeline_encode_batch(
		kind,
		handle,
		C.uint8_t(outgoingOpcode),
		C.uint8_t(currentKeyID),
		ap, al,
		&pids[0],
		C.size_t(len(pids)),
		pp, pl,
		&outPacked,
		&outErr,
	)
	runtime.KeepAlive(keep)
	runtime.KeepAlive(pids)
	runtime.KeepAlive(packed)
	runtime.KeepAlive(aadPrefix)
	if rc != 0 {
		return nil, lastEncodedPacket, true, rsTakeError(outErr, "openvpn pipeline encode failed")
	}
	raw := rsTakeBytes(outPacked)
	if len(raw) < 4 {
		return nil, lastEncodedPacket, true, errors.New("openvpn pipeline: truncated encode output")
	}
	count := int(binary.LittleEndian.Uint32(raw[:4]))
	out := make([]tlsOutgoingDataBuffer, 0, count)
	off := 4
	for i := 0; i < count; i++ {
		if off+12 > len(raw) {
			for _, ep := range out {
				ep.buffer.Release()
			}
			return nil, lastEncodedPacket, true, errors.New("openvpn pipeline: truncated encode entry")
		}
		wireLen := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		pktID := binary.LittleEndian.Uint32(raw[off+4 : off+8])
		aeadBytes := int(binary.LittleEndian.Uint32(raw[off+8 : off+12]))
		off += 12
		if off+wireLen > len(raw) {
			for _, ep := range out {
				ep.buffer.Release()
			}
			return nil, lastEncodedPacket, true, errors.New("openvpn pipeline: truncated wire bytes")
		}
		pktBuf := buf.NewSize(wireLen)
		_, _ = pktBuf.Write(raw[off : off+wireLen])
		off += wireLen
		out = append(out, tlsOutgoingDataBuffer{
			buffer:         pktBuf,
			packetID:       pktID,
			aeadBlockBytes: aeadBytes,
			accountedBytes: wireLen,
		})
	}
	return out, lastEncodedPacket, true, nil
}

type rsDecodedIncomingEntry struct {
	status   byte
	packetID uint32
	payload  *buf.Buffer
	err      error
}

// rsDecodeIncomingRun decodes a contiguous batch of packets sharing one Rust-backed
// receiveCodec in a single FFI call.
func rsDecodeIncomingRun(
	receiveCodec dataCodec,
	packets []*proto.Packet,
	headroom int,
	stopOnDecodeErr bool,
) ([]rsDecodedIncomingEntry, bool) {
	if len(packets) <= 1 {
		return nil, false
	}
	kind, handle, recvMu, keep, ok := rsDataCodecInfo(receiveCodec)
	if !ok {
		return nil, false
	}

	totalPacked := 4
	for _, p := range packets {
		aadLen := 0
		if p.Opcode == proto.OpcodeDataV2 {
			aadLen = 4
		}
		totalPacked += 1 + aadLen + 4 + len(p.Payload)
	}
	packed := make([]byte, 0, totalPacked)
	var cntBuf [4]byte
	binary.LittleEndian.PutUint32(cntBuf[:], uint32(len(packets)))
	packed = append(packed, cntBuf[:]...)
	for _, p := range packets {
		if p.Opcode == proto.OpcodeDataV2 {
			hdr := byte((uint8(p.Opcode) << 3) | (p.KeyID & 0x07))
			packed = append(packed, 4, hdr, p.PeerID[0], p.PeerID[1], p.PeerID[2])
		} else {
			packed = append(packed, 0)
		}
		var lb [4]byte
		binary.LittleEndian.PutUint32(lb[:], uint32(len(p.Payload)))
		packed = append(packed, lb[:]...)
		packed = append(packed, p.Payload...)
	}

	var stopFlag C.uint8_t
	if stopOnDecodeErr {
		stopFlag = 1
	}
	pp, pl := rsBytesPtr(packed)
	var outPacked C.HiddifyBuf

	recvMu.Lock()
	C.hiddify_ovpn_pipeline_decode_batch(
		kind,
		handle,
		0,
		0,
		C.int64_t(time.Now().UnixNano()),
		stopFlag,
		pp, pl,
		&outPacked,
	)
	runtime.KeepAlive(keep)
	recvMu.Unlock()
	runtime.KeepAlive(packed)

	raw := rsTakeBytes(outPacked)
	if len(raw) < 4 {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint32(raw[:4]))
	entries := make([]rsDecodedIncomingEntry, 0, count)
	off := 4
	for i := 0; i < count; i++ {
		if off+9 > len(raw) {
			break
		}
		status := raw[off]
		pktID := binary.LittleEndian.Uint32(raw[off+1 : off+5])
		dlen := int(binary.LittleEndian.Uint32(raw[off+5 : off+9]))
		off += 9
		if off+dlen > len(raw) {
			break
		}
		body := raw[off : off+dlen]
		off += dlen
		switch status {
		case rsOvpnDecodeStatusOK:
			b := buf.NewSize(headroom + dlen)
			if headroom > 0 {
				b.Resize(headroom, 0)
			}
			_, _ = b.Write(body)
			entries = append(entries, rsDecodedIncomingEntry{
				status:   status,
				packetID: pktID,
				payload:  b,
			})
		default:
			entries = append(entries, rsDecodedIncomingEntry{
				status:   status,
				packetID: pktID,
				err:      errors.New(string(body)),
			})
		}
	}
	_ = unsafe.Pointer(nil)
	return entries, true
}
