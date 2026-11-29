package openvpn

/*
#cgo CFLAGS: -I${SRCDIR}/../../rust/include
#cgo darwin,!ios,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo darwin,!ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-darwin/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,!iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo ios,arm64,iossimulator LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-apple-ios-sim/release/libhiddify_rs.a -framework Security
#cgo ios,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-apple-ios/release/libhiddify_rs.a -framework Security
#cgo linux,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo linux,arm64 LDFLAGS: ${SRCDIR}/../../rust/target/aarch64-unknown-linux-gnu/release/libhiddify_rs.a -lm -ldl -lpthread
#cgo windows,amd64 LDFLAGS: ${SRCDIR}/../../rust/target/x86_64-pc-windows-gnu/release/libhiddify_rs.a -lws2_32 -lbcrypt -luserenv -lntdll
#include "hiddify_rs.h"
*/
import "C"

import (
	"crypto/hmac"
	"encoding/binary"
	"errors"
	"hash"
	"net"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/sagernet/sing-openvpn/proto"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

func rsTakeBytes(b C.HiddifyBuf) []byte {
	if b.ptr == nil || b.len == 0 {
		return nil
	}
	defer C.hiddify_rs_buf_free(b)
	return C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
}

func rsTakeError(b C.HiddifyBuf, fallback string) error {
	msg := string(rsTakeBytes(b))
	if msg == "" {
		msg = fallback
	}
	return errors.New(msg)
}

func rsBytesPtr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func rsStrPtr(s string) (*C.uint8_t, C.size_t) {
	if len(s) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(unsafe.StringData(s))), C.size_t(len(s))
}

// =========================================================================
// 1. ReplayWindow (replaces replay_window.go)
// =========================================================================

const (
	defaultReplayWindowSize = 64
	maxReplayWindowSize     = 65536
	defaultReplayWindowTime = 15 * time.Second
	maxReplayWindowTime     = 600 * time.Second
)

type rsReplayCore struct {
	h C.uintptr_t
}

func freeReplay(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_replay_free(h)
	}
}

type replayWindow struct {
	access sync.Mutex
	core   *rsReplayCore
}

func newReplayWindow(windowSize uint32, timeWindow time.Duration) *replayWindow {
	h := C.hiddify_ovpn_replay_new(C.uint32_t(windowSize), C.int64_t(timeWindow))
	c := &rsReplayCore{h: h}
	runtime.AddCleanup(c, freeReplay, h)
	return &replayWindow{core: c}
}

func (w *replayWindow) Accept(packetID uint32) bool {
	if packetID == 0 {
		return false
	}
	w.access.Lock()
	defer w.access.Unlock()
	ok := C.hiddify_ovpn_replay_accept(w.core.h, C.uint32_t(packetID), C.int64_t(time.Now().UnixNano())) != 0
	runtime.KeepAlive(w.core)
	return ok
}

func (w *replayWindow) AcceptLongForm(packetID uint32, timestamp uint32) bool {
	if packetID == 0 {
		return false
	}
	w.access.Lock()
	defer w.access.Unlock()
	ok := C.hiddify_ovpn_replay_accept_long(w.core.h, C.uint32_t(packetID), C.uint32_t(timestamp), C.int64_t(time.Now().UnixNano())) != 0
	runtime.KeepAlive(w.core)
	return ok
}

// =========================================================================
// 2. SessionID HMAC Signer (replaces session_id_hmac.go)
// =========================================================================

const (
	defaultHandshakeWindowSeconds = 60
	sessionIDHMACPastBuckets      = 2
	sessionIDHMACFutureBuckets    = 1
)

type rsSidHmacCore struct {
	h C.uintptr_t
}

func freeSidHmac(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_sid_hmac_free(h)
	}
}

type sessionIDHMACSigner struct {
	core *rsSidHmacCore
}

func newSessionIDHMACSigner() (*sessionIDHMACSigner, error) {
	var h C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_ovpn_sid_hmac_new(C.int64_t(defaultHandshakeWindowSeconds), &h, &oErr) != 0 {
		return nil, rsTakeError(oErr, "init session id hmac signer failed")
	}
	c := &rsSidHmacCore{h: h}
	runtime.AddCleanup(c, freeSidHmac, h)
	return &sessionIDHMACSigner{core: c}, nil
}

func (s *sessionIDHMACSigner) deriveSessionIDAt(clientSessionID proto.SessionID, peerAddress net.Addr, currentTime int64, offset int64) proto.SessionID {
	addrBytes := sessionIDHMACAddress(peerAddress)
	ap, al := rsBytesPtr(addrBytes)
	var out proto.SessionID
	C.hiddify_ovpn_sid_hmac_derive(
		s.core.h,
		(*C.uint8_t)(unsafe.Pointer(&clientSessionID[0])),
		ap, al,
		C.int64_t(currentTime),
		C.int64_t(offset),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	runtime.KeepAlive(s.core)
	return out
}

func (s *sessionIDHMACSigner) validateAt(expectedClientSessionID proto.SessionID, peerAddress net.Addr, serverSessionID proto.SessionID, currentTime int64) bool {
	addrBytes := sessionIDHMACAddress(peerAddress)
	ap, al := rsBytesPtr(addrBytes)
	ok := C.hiddify_ovpn_sid_hmac_validate(
		s.core.h,
		(*C.uint8_t)(unsafe.Pointer(&expectedClientSessionID[0])),
		ap, al,
		(*C.uint8_t)(unsafe.Pointer(&serverSessionID[0])),
		C.int64_t(currentTime),
	) != 0
	runtime.KeepAlive(s.core)
	return ok
}

func sessionIDHMACAddress(peerAddress net.Addr) []byte {
	if peerAddress == nil {
		return nil
	}
	udpAddress, isUDP := peerAddress.(*net.UDPAddr)
	if !isUDP {
		network := []byte(peerAddress.Network())
		address := []byte(peerAddress.String())
		encoded := make([]byte, 4+len(network)+len(address))
		binary.BigEndian.PutUint16(encoded[:2], uint16(len(network)))
		copy(encoded[2:], network)
		offset := 2 + len(network)
		binary.BigEndian.PutUint16(encoded[offset:offset+2], uint16(len(address)))
		copy(encoded[offset+2:], address)
		return encoded
	}
	ipAddress := udpAddress.IP
	addressFamily := byte(6)
	if ipv4Address := ipAddress.To4(); ipv4Address != nil {
		addressFamily = 4
		ipAddress = ipv4Address
	} else {
		ipAddress = ipAddress.To16()
	}
	zone := []byte(udpAddress.Zone)
	encoded := make([]byte, 1+len(ipAddress)+2+2+len(zone))
	encoded[0] = addressFamily
	copy(encoded[1:], ipAddress)
	offset := 1 + len(ipAddress)
	binary.BigEndian.PutUint16(encoded[offset:offset+2], uint16(udpAddress.Port))
	offset += 2
	binary.BigEndian.PutUint16(encoded[offset:offset+2], uint16(len(zone)))
	copy(encoded[offset+2:], zone)
	return encoded
}

// =========================================================================
// 3. LZO1X Compression & Decompression (replaces lzo_compress.go)
// =========================================================================

func compressLZOBlock(input []byte) []byte {
	ip, il := rsBytesPtr(input)
	var out C.HiddifyBuf
	C.hiddify_ovpn_lzo_compress(ip, il, &out)
	return rsTakeBytes(out)
}

func rsDecompressLZOBlock(compressedBlock []byte, maxOut int) ([]byte, error) {
	if len(compressedBlock) == 0 {
		return nil, E.New("empty lzo block")
	}
	ip, il := rsBytesPtr(compressedBlock)
	var out, oErr C.HiddifyBuf
	if C.hiddify_ovpn_lzo_decompress(ip, il, C.size_t(maxOut), &out, &oErr) != 0 {
		return nil, rsTakeError(oErr, "decompress lzo block")
	}
	return rsTakeBytes(out), nil
}

func decompressLZOBlock(compressedBlock []byte) ([]byte, error) {
	return rsDecompressLZOBlock(compressedBlock, openVPNLZOMaxDecompressedSize)
}

// =========================================================================
// 4. Data Channel Fragmentation (replaces data_channel_fragmentation.go)
// =========================================================================

const (
	openVPNFragmentTypeWhole   = 0
	openVPNFragmentTypePartial = 1
	openVPNFragmentTypeLast    = 2

	openVPNFragmentTypeMask       = 0x00000003
	openVPNFragmentTypeShift      = 0
	openVPNFragmentSequenceMask   = 0x000000ff
	openVPNFragmentSequenceShift  = 2
	openVPNFragmentIDMask         = 0x0000001f
	openVPNFragmentIDShift        = 10
	openVPNFragmentSizeMask       = 0x00003fff
	openVPNFragmentSizeShift      = 15
	openVPNFragmentSizeRoundShift = 2
	openVPNFragmentMaxParts       = 32
	openVPNFragmentReceiveWindow  = 25

	openVPNFragmentReassemblyTimeout        = 30 * time.Second
	openVPNFragmentReassemblyMaxBytes       = 4 << 20
	openVPNFragmentReassemblyMaxPacketBytes = 1<<16 - 1
)

type incomingFragmentBuffer struct{}

type rsFragmentHandle struct {
	h C.uintptr_t
}

func freeFragHandle(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_frag_free(h)
	}
}

func (f *dataChannelFraming) ensureFragCoreLocked() *rsFragmentHandle {
	if f.fragCore == nil {
		h := C.hiddify_ovpn_frag_new(
			C.uint32_t(f.outgoingSequence),
			C.int64_t(f.reassemblyTimeout),
			C.size_t(f.reassemblyMaxBytes),
			C.size_t(f.reassemblyMaxPacketBytes),
		)
		c := &rsFragmentHandle{h: h}
		runtime.AddCleanup(c, freeFragHandle, h)
		f.fragCore = c
	} else {
		C.hiddify_ovpn_frag_set_limits(
			f.fragCore.h,
			C.int64_t(f.reassemblyTimeout),
			C.size_t(f.reassemblyMaxBytes),
			C.size_t(f.reassemblyMaxPacketBytes),
		)
	}
	return f.fragCore
}

func (f *dataChannelFraming) encodeFragments(payload []byte, fragmentSize int) ([][]byte, error) {
	f.access.Lock()
	defer f.access.Unlock()
	c := f.ensureFragCoreLocked()
	pp, pl := rsBytesPtr(payload)
	var outPacked, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_frag_encode(c.h, pp, pl, C.int32_t(fragmentSize), &outPacked, &oErr)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, rsTakeError(oErr, "encode fragments failed")
	}
	raw := rsTakeBytes(outPacked)
	if len(raw) < 4 {
		return nil, nil
	}
	count := int(binary.LittleEndian.Uint32(raw[:4]))
	off := 4
	frags := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		n := int(binary.LittleEndian.Uint32(raw[off : off+4]))
		off += 4
		frags = append(frags, append([]byte(nil), raw[off:off+n]...))
		off += n
	}
	return frags, nil
}

func (f *dataChannelFraming) decodeFragment(payload []byte) ([]byte, bool, error) {
	f.access.Lock()
	defer f.access.Unlock()
	c := f.ensureFragCoreLocked()
	pp, pl := rsBytesPtr(payload)
	var complete C.uint8_t
	var outBuf, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_frag_decode(c.h, pp, pl, C.int64_t(time.Now().UnixNano()), &complete, &outBuf, &oErr)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, false, rsTakeError(oErr, "decode fragment failed")
	}
	if complete == 0 {
		return nil, false, nil
	}
	res := rsTakeBytes(outBuf)
	if res == nil {
		res = []byte{}
	}
	return res, true, nil
}

// =========================================================================
// 5. Key Method 2 Wire Codec & TLS1 PRF (replaces PRF & KM2 in key_method.go)
// =========================================================================

func buildTLSKeyMethod2Payload(server bool, message tlsKeyMethodMessage) ([]byte, error) {
	var srvFlag C.uint8_t
	if server {
		srvFlag = 1
	}
	pmp, pml := rsBytesPtr(message.KeySource.PreMaster)
	r1p, r1l := rsBytesPtr(message.KeySource.Random1)
	r2p, r2l := rsBytesPtr(message.KeySource.Random2)
	op, ol := rsStrPtr(message.OptionsString)
	up, ul := rsStrPtr(message.Username)
	pp, pl := rsStrPtr(message.Password)
	pip, pil := rsStrPtr(message.PeerInfo)
	var outBuf, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_km2_build(srvFlag, pmp, pml, r1p, r1l, r2p, r2l, op, ol, up, ul, pp, pl, pip, pil, &outBuf, &oErr)
	if rc != 0 {
		return nil, rsTakeError(oErr, "build key-method 2 payload failed")
	}
	return rsTakeBytes(outBuf), nil
}

func parseTLSKeyMethod2Payload(payload []byte, server bool) (tlsKeyMethodMessage, error) {
	var srvFlag C.uint8_t
	if server {
		srvFlag = 1
	}
	pp, pl := rsBytesPtr(payload)
	var cMsg C.COvpnKm2Parsed
	var oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_km2_parse(pp, pl, srvFlag, &cMsg, &oErr)
	if rc != 0 {
		return tlsKeyMethodMessage{}, rsTakeError(oErr, "parse key-method 2 payload failed")
	}
	var msg tlsKeyMethodMessage
	if !server {
		msg.KeySource.PreMaster = rsTakeBytes(cMsg.pre_master)
	} else {
		_ = rsTakeBytes(cMsg.pre_master)
	}
	msg.KeySource.Random1 = C.GoBytes(unsafe.Pointer(&cMsg.random1[0]), 32)
	msg.KeySource.Random2 = C.GoBytes(unsafe.Pointer(&cMsg.random2[0]), 32)
	msg.OptionsString = string(rsTakeBytes(cMsg.options))
	msg.Username = string(rsTakeBytes(cMsg.username))
	msg.Password = string(rsTakeBytes(cMsg.password))
	msg.PeerInfo = string(rsTakeBytes(cMsg.peer_info))
	return msg, nil
}

func openvpnTLS1PRF(secret []byte, seed []byte, outputLength int) []byte {
	if outputLength <= 0 {
		return nil
	}
	sp, sl := rsBytesPtr(secret)
	sdp, sdl := rsBytesPtr(seed)
	var out C.HiddifyBuf
	C.hiddify_ovpn_tls1_prf(sp, sl, sdp, sdl, C.size_t(outputLength), &out)
	return rsTakeBytes(out)
}

func openvpnPRF(secret []byte, label string, clientSeed, serverSeed, clientSessionID, serverSessionID []byte, outputLength int) []byte {
	if outputLength <= 0 {
		return nil
	}
	sp, sl := rsBytesPtr(secret)
	lp, ll := rsStrPtr(label)
	csp, csl := rsBytesPtr(clientSeed)
	ssp, ssl := rsBytesPtr(serverSeed)
	cip, cil := rsBytesPtr(clientSessionID)
	sip, sil := rsBytesPtr(serverSessionID)
	var out C.HiddifyBuf
	C.hiddify_ovpn_prf(sp, sl, lp, ll, csp, csl, ssp, ssl, cip, cil, sip, sil, C.size_t(outputLength), &out)
	return rsTakeBytes(out)
}

func deriveTLSKeyMaterialPRF(clientPreMaster, clientRandom1, serverRandom1, clientRandom2, serverRandom2 []byte, clientSessionID, serverSessionID proto.SessionID) []byte {
	pmp, pml := rsBytesPtr(clientPreMaster)
	c1p, c1l := rsBytesPtr(clientRandom1)
	s1p, s1l := rsBytesPtr(serverRandom1)
	c2p, c2l := rsBytesPtr(clientRandom2)
	s2p, s2l := rsBytesPtr(serverRandom2)
	out := make([]byte, 256)
	C.hiddify_ovpn_derive_key_material_prf(
		pmp, pml, c1p, c1l, s1p, s1l, c2p, c2l, s2p, s2l,
		(*C.uint8_t)(unsafe.Pointer(&clientSessionID[0])),
		(*C.uint8_t)(unsafe.Pointer(&serverSessionID[0])),
		(*C.uint8_t)(unsafe.Pointer(&out[0])),
	)
	return out
}

// =========================================================================
// 6. Control Wrap (tls-auth, tls-crypt, tls-crypt-v2, PEM) (replaces control_wrap.go)
// =========================================================================

const (
	tlsControlHeaderLength        = 1 + 8
	tlsControlPacketIDLength      = 8
	tlsCryptTagLength             = 32
	tlsCryptBlockLength           = 16
	tlsCryptV2ClientPEMType       = "OpenVPN tls-crypt-v2 client key"
	tlsCryptV2ServerPEMType       = "OpenVPN tls-crypt-v2 server key"
	tlsCryptV2ClientKeyDataLength = 256
	tlsCryptV2ServerKeyLength     = 128
	tlsCryptKeyDirectionNormal    = 0
	tlsCryptKeyDirectionInverse   = 1

	tlsCryptV2EarlyNegotiationStart         = 0x0f000000
	tlsCryptV2TLVTypeEarlyNegotiationFlags  = 0x0001
	tlsCryptV2EarlyNegotiationFlagResendWKC = 0x0001
)

type tlsControlProtection struct {
	auth             *controlAuthCodec
	crypt            *controlCryptCodec
	cryptV2ServerKey []byte
}

func (p tlsControlProtection) newSessionProtection() tlsControlProtection {
	return tlsControlProtection{
		auth:             p.auth.newSessionCodec(),
		crypt:            p.crypt.newSessionCodec(),
		cryptV2ServerKey: p.cryptV2ServerKey,
	}
}

func (p tlsControlProtection) controlPacketOverhead() int {
	if p.crypt != nil || len(p.cryptV2ServerKey) > 0 {
		return tlsControlPacketIDLength + tlsCryptTagLength + tlsCryptBlockLength
	}
	if p.auth != nil {
		return p.auth.digestSize + tlsControlPacketIDLength
	}
	return 0
}

func (p tlsControlProtection) encodeOutgoingControlPacket(rawPacket []byte) []byte {
	if p.crypt != nil {
		return p.crypt.encodeControlPacket(rawPacket)
	}
	if p.auth != nil {
		return p.auth.encodeControlPacket(rawPacket)
	}
	return rawPacket
}

func (p *tlsControlProtection) decodeIncomingControlPacket(rawPacket []byte) ([]byte, error) {
	if len(rawPacket) < tlsControlHeaderLength {
		return nil, E.New("invalid tls control packet")
	}
	packetBytes := rawPacket
	opcode := proto.Opcode(rawPacket[0] >> 3)
	if opcode == proto.OpcodeControlHardResetClientV3 || opcode == proto.OpcodeControlWKCv1 {
		strippedPacket, err := p.extractTLSCryptV2ClientKey(rawPacket)
		if err != nil {
			return nil, err
		}
		packetBytes = strippedPacket
	}
	if p.crypt != nil {
		decodedPacket, decoded := p.crypt.decodeControlPacket(packetBytes)
		if !decoded {
			return nil, E.New("invalid tls-crypt packet")
		}
		return decodedPacket, nil
	}
	if p.auth != nil {
		decodedPacket, decoded := p.auth.decodeControlPacket(packetBytes)
		if !decoded {
			return nil, E.New("invalid tls-auth packet")
		}
		return decodedPacket, nil
	}
	if len(p.cryptV2ServerKey) > 0 {
		return nil, E.New("missing tls-crypt-v2 wrapped client key")
	}
	return packetBytes, nil
}

func (p *tlsControlProtection) extractTLSCryptV2ClientKey(rawPacket []byte) ([]byte, error) {
	if len(p.cryptV2ServerKey) == 0 {
		return nil, E.New("peer wants tls-crypt-v2 but no server key is present")
	}
	if len(rawPacket) < tlsControlHeaderLength+2 {
		return nil, E.New("invalid tls-crypt-v2 packet")
	}
	wrappedKeyLength := int(binary.BigEndian.Uint16(rawPacket[len(rawPacket)-2:]))
	if wrappedKeyLength < tlsCryptTagLength+2 || wrappedKeyLength > len(rawPacket)-tlsControlHeaderLength {
		return nil, E.New("invalid tls-crypt-v2 wrapped key")
	}
	packetBytes := rawPacket[:len(rawPacket)-wrappedKeyLength]
	if p.crypt != nil {
		return packetBytes, nil
	}
	clientKeyMaterial, err := unwrapTLSCryptV2ClientKey(rawPacket[len(rawPacket)-wrappedKeyLength:], p.cryptV2ServerKey)
	if err != nil {
		return nil, err
	}
	cryptCodec, err := newControlCryptCodecFromMaterial(clientKeyMaterial, tlsCryptKeyDirectionNormal)
	if err != nil {
		return nil, err
	}
	p.crypt = cryptCodec
	return packetBytes, nil
}

type tlsPacketIDState struct {
	access    sync.Mutex
	nextID    uint32
	timestamp uint32
	onSeed    func(nextID uint32)
}

func (s *tlsPacketIDState) seedNextID(nextID uint32) {
	if s.onSeed != nil {
		s.onSeed(nextID)
		return
	}
	s.access.Lock()
	defer s.access.Unlock()
	s.nextID = nextID
	if s.timestamp == 0 {
		s.timestamp = uint32(time.Now().Unix())
	}
}

func (s *tlsPacketIDState) next() [tlsControlPacketIDLength]byte {
	s.access.Lock()
	defer s.access.Unlock()
	if s.timestamp == 0 {
		s.timestamp = uint32(time.Now().Unix())
	}
	if s.nextID == 0xFFFFFFFF {
		currentTime := uint32(time.Now().Unix())
		if currentTime > s.timestamp {
			s.timestamp = currentTime
		}
		s.nextID = 0
	}
	s.nextID++
	var packetID [tlsControlPacketIDLength]byte
	binary.BigEndian.PutUint32(packetID[:4], s.nextID)
	binary.BigEndian.PutUint32(packetID[4:], s.timestamp)
	return packetID
}

type rsCtrlAuthCore struct {
	h C.uintptr_t
}

func freeCtrlAuth(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_ctrl_auth_free(h)
	}
}

type controlAuthCodec struct {
	access     sync.Mutex
	rs         *rsCtrlAuthCore
	digestSize int
	sendState  tlsPacketIDState

	// Fallback fields only for RIPEMD160
	sendKey      []byte
	receiveKeys  [][]byte
	receiveState *replayWindow
	hashFactory  func() hash.Hash
}

func newControlAuthCodecWithAuth(staticKey Material, keyDirection int, authName string) (*controlAuthCodec, error) {
	staticKeyMaterial, err := loadStaticKeyMaterialFromSource(staticKey)
	if err != nil {
		return nil, err
	}
	if authName == "RIPEMD160" {
		return newControlAuthCodecFallback(staticKeyMaterial, keyDirection, authName)
	}
	mp, ml := rsBytesPtr(staticKeyMaterial)
	ap, al := rsStrPtr(authName)
	var handle C.uintptr_t
	var dsize C.size_t
	var oErr C.HiddifyBuf
	if C.hiddify_ovpn_ctrl_auth_new(mp, ml, C.int32_t(keyDirection), ap, al, &handle, &dsize, &oErr) != 0 {
		return nil, rsTakeError(oErr, "init tls-auth failed")
	}
	core := &rsCtrlAuthCore{h: handle}
	runtime.AddCleanup(core, freeCtrlAuth, handle)
	c := &controlAuthCodec{
		rs:         core,
		digestSize: int(dsize),
	}
	c.sendState.onSeed = func(nextID uint32) {
		c.access.Lock()
		defer c.access.Unlock()
		C.hiddify_ovpn_ctrl_auth_seed_next_id(c.rs.h, C.uint32_t(nextID), C.uint32_t(time.Now().Unix()))
		runtime.KeepAlive(c.rs)
	}
	return c, nil
}

func (c *controlAuthCodec) newSessionCodec() *controlAuthCodec {
	if c == nil {
		return nil
	}
	if c.rs != nil {
		c.access.Lock()
		h := C.hiddify_ovpn_ctrl_auth_clone_session(c.rs.h)
		runtime.KeepAlive(c.rs)
		c.access.Unlock()
		core := &rsCtrlAuthCore{h: h}
		runtime.AddCleanup(core, freeCtrlAuth, h)
		n := &controlAuthCodec{
			rs:         core,
			digestSize: c.digestSize,
		}
		n.sendState.onSeed = func(nextID uint32) {
			n.access.Lock()
			defer n.access.Unlock()
			C.hiddify_ovpn_ctrl_auth_seed_next_id(n.rs.h, C.uint32_t(nextID), C.uint32_t(time.Now().Unix()))
			runtime.KeepAlive(n.rs)
		}
		return n
	}
	receiveKeys := make([][]byte, len(c.receiveKeys))
	for i, rk := range c.receiveKeys {
		receiveKeys[i] = append([]byte(nil), rk...)
	}
	return &controlAuthCodec{
		sendKey:      append([]byte(nil), c.sendKey...),
		receiveKeys:  receiveKeys,
		receiveState: newReplayWindow(defaultReplayWindowSize, defaultReplayWindowTime),
		hashFactory:  c.hashFactory,
		digestSize:   c.digestSize,
	}
}

func (c *controlAuthCodec) encodeControlPacket(rawPacket []byte) []byte {
	if c == nil || len(rawPacket) < tlsControlHeaderLength {
		return append([]byte{}, rawPacket...)
	}
	if c.rs != nil {
		c.access.Lock()
		defer c.access.Unlock()
		rp, rl := rsBytesPtr(rawPacket)
		var out C.HiddifyBuf
		C.hiddify_ovpn_ctrl_auth_encode(c.rs.h, rp, rl, C.uint32_t(time.Now().Unix()), &out)
		runtime.KeepAlive(c.rs)
		return rsTakeBytes(out)
	}
	packetID := c.sendState.next()
	authInput := make([]byte, 0, len(packetID)+len(rawPacket))
	authInput = append(authInput, packetID[:]...)
	authInput = append(authInput, rawPacket...)
	mac := hmac.New(c.hashFactory, c.sendKey)
	mac.Write(authInput)
	digest := mac.Sum(nil)
	encoded := make([]byte, 0, len(rawPacket)+len(digest)+len(packetID))
	encoded = append(encoded, rawPacket[:tlsControlHeaderLength]...)
	encoded = append(encoded, digest...)
	encoded = append(encoded, packetID[:]...)
	encoded = append(encoded, rawPacket[tlsControlHeaderLength:]...)
	return encoded
}

func (c *controlAuthCodec) decodeControlPacket(rawPacket []byte) ([]byte, bool) {
	if c == nil || len(rawPacket) < tlsControlHeaderLength+c.digestSize+tlsControlPacketIDLength {
		return nil, false
	}
	if c.rs != nil {
		c.access.Lock()
		defer c.access.Unlock()
		rp, rl := rsBytesPtr(rawPacket)
		var out C.HiddifyBuf
		ok := C.hiddify_ovpn_ctrl_auth_decode(c.rs.h, rp, rl, C.int64_t(time.Now().UnixNano()), &out) != 0
		runtime.KeepAlive(c.rs)
		if !ok {
			return nil, false
		}
		return rsTakeBytes(out), true
	}
	header := rawPacket[:tlsControlHeaderLength]
	receivedDigest := rawPacket[tlsControlHeaderLength : tlsControlHeaderLength+c.digestSize]
	packetIDBytes := rawPacket[tlsControlHeaderLength+c.digestSize : tlsControlHeaderLength+c.digestSize+tlsControlPacketIDLength]
	body := rawPacket[tlsControlHeaderLength+c.digestSize+tlsControlPacketIDLength:]
	authInput := make([]byte, 0, len(packetIDBytes)+len(header)+len(body))
	authInput = append(authInput, packetIDBytes...)
	authInput = append(authInput, header...)
	authInput = append(authInput, body...)
	for _, rk := range c.receiveKeys {
		mac := hmac.New(c.hashFactory, rk)
		mac.Write(authInput)
		if !hmac.Equal(receivedDigest, mac.Sum(nil)) {
			continue
		}
		packetID := binary.BigEndian.Uint32(packetIDBytes[:4])
		packetTimestamp := binary.BigEndian.Uint32(packetIDBytes[4:])
		if c.receiveState != nil && !c.receiveState.AcceptLongForm(packetID, packetTimestamp) {
			return nil, false
		}
		decoded := make([]byte, 0, len(header)+len(body))
		decoded = append(decoded, header...)
		decoded = append(decoded, body...)
		return decoded, true
	}
	return nil, false
}

type rsCtrlCryptCore struct {
	h C.uintptr_t
}

func freeCtrlCrypt(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_ctrl_crypt_free(h)
	}
}

type controlCryptCodec struct {
	access    sync.Mutex
	rs        *rsCtrlCryptCore
	sendState tlsPacketIDState
}

func newControlCryptCodec(staticKey Material, keyDirection int) (*controlCryptCodec, error) {
	staticKeyMaterial, err := loadStaticKeyMaterialFromSource(staticKey)
	if err != nil {
		return nil, err
	}
	return newControlCryptCodecFromMaterial(staticKeyMaterial, keyDirection)
}

func newControlCryptCodecFromMaterial(staticKeyMaterial []byte, keyDirection int) (*controlCryptCodec, error) {
	mp, ml := rsBytesPtr(staticKeyMaterial)
	var handle C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_ovpn_ctrl_crypt_new(mp, ml, C.int32_t(keyDirection), &handle, &oErr) != 0 {
		return nil, rsTakeError(oErr, "init tls-crypt failed")
	}
	core := &rsCtrlCryptCore{h: handle}
	runtime.AddCleanup(core, freeCtrlCrypt, handle)
	c := &controlCryptCodec{rs: core}
	c.sendState.onSeed = func(nextID uint32) {
		c.access.Lock()
		defer c.access.Unlock()
		C.hiddify_ovpn_ctrl_crypt_seed_next_id(c.rs.h, C.uint32_t(nextID), C.uint32_t(time.Now().Unix()))
		runtime.KeepAlive(c.rs)
	}
	return c, nil
}

func (c *controlCryptCodec) newSessionCodec() *controlCryptCodec {
	if c == nil {
		return nil
	}
	c.access.Lock()
	h := C.hiddify_ovpn_ctrl_crypt_clone_session(c.rs.h)
	runtime.KeepAlive(c.rs)
	c.access.Unlock()
	core := &rsCtrlCryptCore{h: h}
	runtime.AddCleanup(core, freeCtrlCrypt, h)
	n := &controlCryptCodec{rs: core}
	n.sendState.onSeed = func(nextID uint32) {
		n.access.Lock()
		defer n.access.Unlock()
		C.hiddify_ovpn_ctrl_crypt_seed_next_id(n.rs.h, C.uint32_t(nextID), C.uint32_t(time.Now().Unix()))
		runtime.KeepAlive(n.rs)
	}
	return n
}

func (c *controlCryptCodec) encodeControlPacket(rawPacket []byte) []byte {
	if c == nil || len(rawPacket) < tlsControlHeaderLength {
		return append([]byte{}, rawPacket...)
	}
	c.access.Lock()
	defer c.access.Unlock()
	rp, rl := rsBytesPtr(rawPacket)
	var out C.HiddifyBuf
	C.hiddify_ovpn_ctrl_crypt_encode(c.rs.h, rp, rl, C.uint32_t(time.Now().Unix()), &out)
	runtime.KeepAlive(c.rs)
	return rsTakeBytes(out)
}

func (c *controlCryptCodec) decodeControlPacket(rawPacket []byte) ([]byte, bool) {
	if c == nil || len(rawPacket) < tlsControlHeaderLength+tlsControlPacketIDLength+tlsCryptTagLength {
		return nil, false
	}
	c.access.Lock()
	defer c.access.Unlock()
	rp, rl := rsBytesPtr(rawPacket)
	var out C.HiddifyBuf
	ok := C.hiddify_ovpn_ctrl_crypt_decode(c.rs.h, rp, rl, C.int64_t(time.Now().UnixNano()), &out) != 0
	runtime.KeepAlive(c.rs)
	if !ok {
		return nil, false
	}
	return rsTakeBytes(out), true
}

func tlsCryptV2ResetAnnouncesEarlyNegotiation(rawPacket []byte) bool {
	if len(rawPacket) < tlsControlHeaderLength+4 {
		return false
	}
	packetID := binary.BigEndian.Uint32(rawPacket[tlsControlHeaderLength : tlsControlHeaderLength+4])
	return packetID&tlsCryptV2EarlyNegotiationStart == tlsCryptV2EarlyNegotiationStart
}

func tlsCryptV2ServerRequestsWrappedClientKeyResend(payload []byte) (bool, error) {
	flags, err := parseTLSCryptV2EarlyNegotiationFlags(payload)
	if err != nil {
		return false, err
	}
	return flags&tlsCryptV2EarlyNegotiationFlagResendWKC != 0, nil
}

func parseTLSCryptV2EarlyNegotiationFlags(payload []byte) (uint16, error) {
	pp, pl := rsBytesPtr(payload)
	var flags C.uint16_t
	var oErr C.HiddifyBuf
	if C.hiddify_ovpn_parse_early_neg_flags(pp, pl, &flags, &oErr) != 0 {
		return 0, rsTakeError(oErr, "malformed tls-crypt-v2 early negotiation")
	}
	return uint16(flags), nil
}

func appendTLSCryptV2WrappedClientKey(rawPacket []byte, wrappedClientKey []byte, opcode proto.Opcode) []byte {
	if len(wrappedClientKey) > 0 && (opcode == proto.OpcodeControlHardResetClientV3 || opcode == proto.OpcodeControlWKCv1) {
		return append(rawPacket, wrappedClientKey...)
	}
	return rawPacket
}

func loadTLSCryptV2ClientKey(staticKey Material) ([]byte, []byte, error) {
	keyBytes, err := loadNamedPEMBytes(staticKey, tlsCryptV2ClientPEMType)
	if err != nil {
		return nil, nil, err
	}
	if len(keyBytes) < tlsCryptV2ClientKeyDataLength {
		return nil, nil, E.New("invalid tls-crypt-v2 client key")
	}
	keyMaterial := append([]byte{}, keyBytes[:tlsCryptV2ClientKeyDataLength]...)
	wrappedClientKey := append([]byte{}, keyBytes[tlsCryptV2ClientKeyDataLength:]...)
	if len(wrappedClientKey) == 0 {
		return nil, nil, E.New("missing wrapped tls-crypt-v2 client key")
	}
	return keyMaterial, wrappedClientKey, nil
}

func loadTLSCryptV2ServerKey(staticKey Material) ([]byte, error) {
	keyBytes, err := loadNamedPEMBytes(staticKey, tlsCryptV2ServerPEMType)
	if err != nil {
		return nil, err
	}
	if len(keyBytes) < tlsCryptV2ServerKeyLength {
		return nil, E.New("invalid tls-crypt-v2 server key")
	}
	return append([]byte{}, keyBytes[:tlsCryptV2ServerKeyLength]...), nil
}

func unwrapTLSCryptV2ClientKey(wrappedClientKey []byte, serverKey []byte) ([]byte, error) {
	wp, wl := rsBytesPtr(wrappedClientKey)
	sp, sl := rsBytesPtr(serverKey)
	var out, oErr C.HiddifyBuf
	if C.hiddify_ovpn_unwrap_crypt_v2_client_key(wp, wl, sp, sl, &out, &oErr) != 0 {
		return nil, rsTakeError(oErr, "tls-crypt-v2 client key authentication failed")
	}
	return rsTakeBytes(out), nil
}

func loadNamedPEMBytes(input Material, expectedType string) ([]byte, error) {
	if !input.IsSet() {
		return nil, ErrMissingStaticKey
	}
	pemBytes, err := loadMaterial(input)
	if err != nil {
		return nil, err
	}
	pp, pl := rsBytesPtr(pemBytes)
	tp, tl := rsStrPtr(expectedType)
	var out, oErr C.HiddifyBuf
	if C.hiddify_ovpn_parse_named_pem(pp, pl, tp, tl, &out, &oErr) != 0 {
		return nil, rsTakeError(oErr, "invalid pem content")
	}
	return rsTakeBytes(out), nil
}

func loadStaticKeyMaterialFromSource(staticKey Material) ([]byte, error) {
	staticKeyContent, err := loadMaterial(staticKey)
	if err != nil {
		return nil, err
	}
	if len(staticKeyContent) == 0 {
		return nil, ErrMissingStaticKey
	}
	pp, pl := rsBytesPtr(staticKeyContent)
	out := make([]byte, 256)
	var oErr C.HiddifyBuf
	if C.hiddify_ovpn_parse_static_key(pp, pl, (*C.uint8_t)(unsafe.Pointer(&out[0])), &oErr) != 0 {
		return nil, rsTakeError(oErr, "invalid static key")
	}
	return out, nil
}

// =========================================================================
// 7. Data Channel Codecs (AEAD, CBC, Static, Stream)
// =========================================================================

const tlsDataAEADTagSize = 16

type rsAeadCodecCore struct {
	h C.uintptr_t
}

func freeAeadCodec(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_aead_free(h)
	}
}

type tlsGCMDataCodec struct {
	recvAccess sync.Mutex
	core       *rsAeadCodecCore
}

func newTLSAeadDataCodec(keyMaterial []byte, server bool, cipherName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	kp, kl := rsBytesPtr(keyMaterial)
	cp, cl := rsStrPtr(cipherName)
	var srvFlag C.uint8_t
	if server {
		srvFlag = 1
	}
	var h C.uintptr_t
	var oErr C.HiddifyBuf
	if C.hiddify_ovpn_aead_new(kp, kl, srvFlag, cp, cl, C.uint32_t(replayWindowSize), C.int64_t(replayWindowTime), &h, &oErr) != 0 {
		return nil, rsTakeError(oErr, "init aead data codec failed")
	}
	c := &rsAeadCodecCore{h: h}
	runtime.AddCleanup(c, freeAeadCodec, h)
	return &tlsGCMDataCodec{core: c}, nil
}

func newTLSGCMDataCodec(keyMaterial []byte, server bool, cipherName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	return newTLSAeadDataCodec(keyMaterial, server, cipherName, replayWindowSize, replayWindowTime)
}

func newTLSChaCha20Poly1305DataCodec(keyMaterial []byte, server bool, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	return newTLSAeadDataCodec(keyMaterial, server, "CHACHA20-POLY1305", replayWindowSize, replayWindowTime)
}

func (c *tlsGCMDataCodec) EncodedLength(payloadLength int) int {
	return 4 + tlsDataAEADTagSize + payloadLength
}

func (c *tlsGCMDataCodec) Encode(packetID uint32, aadPrefix []byte, payload []byte) ([]byte, error) {
	ap, al := rsBytesPtr(aadPrefix)
	pp, pl := rsBytesPtr(payload)
	var out, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_aead_encode(c.core.h, C.uint32_t(packetID), ap, al, pp, pl, &out, &oErr)
	runtime.KeepAlive(c.core)
	if rc != 0 {
		return nil, rsTakeError(oErr, "aead encode failed")
	}
	return rsTakeBytes(out), nil
}

func (c *tlsGCMDataCodec) EncodeBuffer(packetID uint32, aadPrefix []byte, payload *buf.Buffer) (*buf.Buffer, error) {
	encoded, err := c.Encode(packetID, aadPrefix, payload.Bytes())
	if err != nil {
		payload.Release()
		return nil, err
	}
	outBuf := buf.NewSize(payload.Start() + len(encoded))
	outBuf.Resize(payload.Start(), 0)
	_, _ = outBuf.Write(encoded)
	payload.Release()
	return outBuf, nil
}

func (c *tlsGCMDataCodec) Decode(aadPrefix []byte, payload []byte) (uint32, []byte, error) {
	c.recvAccess.Lock()
	defer c.recvAccess.Unlock()
	ap, al := rsBytesPtr(aadPrefix)
	pp, pl := rsBytesPtr(payload)
	var pid C.uint32_t
	var out, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_aead_decode(c.core.h, ap, al, pp, pl, C.int64_t(time.Now().UnixNano()), &pid, &out, &oErr)
	runtime.KeepAlive(c.core)
	if rc != 0 {
		return 0, nil, rsTakeError(oErr, "aead decode failed")
	}
	res := rsTakeBytes(out)
	if res == nil {
		res = []byte{}
	}
	return uint32(pid), res, nil
}

func (c *tlsGCMDataCodec) DecodeBuffer(aadPrefix []byte, payload []byte, headroom int) (uint32, *buf.Buffer, error) {
	pid, decoded, err := c.Decode(aadPrefix, payload)
	if err != nil {
		return 0, nil, err
	}
	return pid, newDataPacketBuffer(headroom, decoded), nil
}

// --- Rust-backed AES-CBC / NONE (TLS & Static Key) ---

type rsCbcCodecCore struct {
	h C.uintptr_t
}

func freeCbcCodec(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_cbc_free(h)
	}
}

type rsCbcDataCodec struct {
	recvAccess sync.Mutex
	core       *rsCbcCodecCore
}

func isRustSupportedCbc(cipherName, authName string) bool {
	switch cipherName {
	case "AES-128-CBC", "AES-192-CBC", "AES-256-CBC", "NONE":
	default:
		return false
	}
	return authName != "RIPEMD160"
}

func newTLSCBCDataCodec(keyMaterial []byte, server bool, cipherName string, authName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	if isRustSupportedCbc(cipherName, authName) {
		kp, kl := rsBytesPtr(keyMaterial)
		cp, cl := rsStrPtr(cipherName)
		ap, al := rsStrPtr(authName)
		var srvFlag C.uint8_t
		if server {
			srvFlag = 1
		}
		var h C.uintptr_t
		var oErr C.HiddifyBuf
		if C.hiddify_ovpn_cbc_new_tls(kp, kl, srvFlag, cp, cl, ap, al, C.uint32_t(replayWindowSize), C.int64_t(replayWindowTime), &h, &oErr) != 0 {
			return nil, rsTakeError(oErr, "init cbc data codec failed")
		}
		c := &rsCbcCodecCore{h: h}
		runtime.AddCleanup(c, freeCbcCodec, h)
		return &rsCbcDataCodec{core: c}, nil
	}
	return newTLSCBCDataCodecFallback(keyMaterial, server, cipherName, authName, replayWindowSize, replayWindowTime)
}

func newStaticKeyDataCodec(staticKey Material, keyDirection int, cipherName string, authName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	staticKeyMaterial, err := loadStaticKeyMaterialFromSource(staticKey)
	if err != nil {
		return nil, err
	}
	if isRustSupportedCbc(cipherName, authName) {
		kp, kl := rsBytesPtr(staticKeyMaterial)
		cp, cl := rsStrPtr(cipherName)
		ap, al := rsStrPtr(authName)
		var h C.uintptr_t
		var oErr C.HiddifyBuf
		if C.hiddify_ovpn_cbc_new_static(kp, kl, C.int32_t(keyDirection), cp, cl, ap, al, C.uint32_t(time.Now().Unix()), C.uint32_t(replayWindowSize), C.int64_t(replayWindowTime), &h, &oErr) != 0 {
			return nil, rsTakeError(oErr, "init static cbc data codec failed")
		}
		c := &rsCbcCodecCore{h: h}
		runtime.AddCleanup(c, freeCbcCodec, h)
		return &rsCbcDataCodec{core: c}, nil
	}
	return newStaticKeyDataCodecFallback(staticKeyMaterial, keyDirection, cipherName, authName, replayWindowSize, replayWindowTime)
}

func (c *rsCbcDataCodec) EncodedLength(payloadLength int) int {
	n := int(C.hiddify_ovpn_cbc_encoded_len(c.core.h, C.size_t(payloadLength)))
	runtime.KeepAlive(c.core)
	return n
}

func (c *rsCbcDataCodec) Encode(packetID uint32, aadPrefix []byte, payload []byte) ([]byte, error) {
	_ = aadPrefix
	pp, pl := rsBytesPtr(payload)
	var out, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_cbc_encode(c.core.h, C.uint32_t(packetID), pp, pl, &out, &oErr)
	runtime.KeepAlive(c.core)
	if rc != 0 {
		return nil, rsTakeError(oErr, "cbc encode failed")
	}
	return rsTakeBytes(out), nil
}

func (c *rsCbcDataCodec) EncodeBuffer(packetID uint32, aadPrefix []byte, payload *buf.Buffer) (*buf.Buffer, error) {
	encoded, err := c.Encode(packetID, aadPrefix, payload.Bytes())
	if err != nil {
		payload.Release()
		return nil, err
	}
	outBuf := buf.NewSize(payload.Start() + len(encoded))
	outBuf.Resize(payload.Start(), 0)
	_, _ = outBuf.Write(encoded)
	payload.Release()
	return outBuf, nil
}

func (c *rsCbcDataCodec) Decode(aadPrefix []byte, payload []byte) (uint32, []byte, error) {
	_ = aadPrefix
	c.recvAccess.Lock()
	defer c.recvAccess.Unlock()
	pp, pl := rsBytesPtr(payload)
	var pid C.uint32_t
	var out, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_cbc_decode(c.core.h, pp, pl, C.int64_t(time.Now().UnixNano()), &pid, &out, &oErr)
	runtime.KeepAlive(c.core)
	if rc != 0 {
		return 0, nil, rsTakeError(oErr, "cbc decode failed")
	}
	res := rsTakeBytes(out)
	if res == nil {
		res = []byte{}
	}
	return uint32(pid), res, nil
}

func (c *rsCbcDataCodec) DecodeBuffer(aadPrefix []byte, payload []byte, headroom int) (uint32, *buf.Buffer, error) {
	pid, decoded, err := c.Decode(aadPrefix, payload)
	if err != nil {
		return 0, nil, err
	}
	return pid, newDataPacketBuffer(headroom, decoded), nil
}

// --- Rust-backed AES-CFB / AES-OFB Stream Data Codec ---

type rsStreamCodecCore struct {
	h C.uintptr_t
}

func freeStreamCodec(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_stream_free(h)
	}
}

type rsStreamDataCodec struct {
	recvAccess sync.Mutex
	core       *rsStreamCodecCore
}

func isRustSupportedStream(cipherName, authName string) bool {
	switch cipherName {
	case "AES-128-CFB", "AES-192-CFB", "AES-256-CFB",
		"AES-128-OFB", "AES-192-OFB", "AES-256-OFB":
	default:
		return false
	}
	return authName != "RIPEMD160"
}

func newTLSStreamDataCodec(keyMaterial []byte, server bool, cipherName string, authName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	if isRustSupportedStream(cipherName, authName) {
		kp, kl := rsBytesPtr(keyMaterial)
		cp, cl := rsStrPtr(cipherName)
		ap, al := rsStrPtr(authName)
		var srvFlag C.uint8_t
		if server {
			srvFlag = 1
		}
		var h C.uintptr_t
		var oErr C.HiddifyBuf
		if C.hiddify_ovpn_stream_new(kp, kl, srvFlag, cp, cl, ap, al, C.uint32_t(time.Now().Unix()), C.uint32_t(replayWindowSize), C.int64_t(replayWindowTime), &h, &oErr) != 0 {
			return nil, rsTakeError(oErr, "init stream data codec failed")
		}
		c := &rsStreamCodecCore{h: h}
		runtime.AddCleanup(c, freeStreamCodec, h)
		return &rsStreamDataCodec{core: c}, nil
	}
	return newTLSStreamDataCodecFallback(keyMaterial, server, cipherName, authName, replayWindowSize, replayWindowTime)
}

func (c *rsStreamDataCodec) EncodedLength(payloadLength int) int {
	n := int(C.hiddify_ovpn_stream_encoded_len(c.core.h, C.size_t(payloadLength)))
	runtime.KeepAlive(c.core)
	return n
}

func (c *rsStreamDataCodec) Encode(packetID uint32, aadPrefix []byte, payload []byte) ([]byte, error) {
	_ = aadPrefix
	pp, pl := rsBytesPtr(payload)
	var out, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_stream_encode(c.core.h, C.uint32_t(packetID), pp, pl, &out, &oErr)
	runtime.KeepAlive(c.core)
	if rc != 0 {
		return nil, rsTakeError(oErr, "stream encode failed")
	}
	return rsTakeBytes(out), nil
}

func (c *rsStreamDataCodec) EncodeBuffer(packetID uint32, aadPrefix []byte, payload *buf.Buffer) (*buf.Buffer, error) {
	encoded, err := c.Encode(packetID, aadPrefix, payload.Bytes())
	if err != nil {
		payload.Release()
		return nil, err
	}
	outBuf := buf.NewSize(payload.Start() + len(encoded))
	outBuf.Resize(payload.Start(), 0)
	_, _ = outBuf.Write(encoded)
	payload.Release()
	return outBuf, nil
}

func (c *rsStreamDataCodec) Decode(aadPrefix []byte, payload []byte) (uint32, []byte, error) {
	_ = aadPrefix
	c.recvAccess.Lock()
	defer c.recvAccess.Unlock()
	pp, pl := rsBytesPtr(payload)
	var pid C.uint32_t
	var out, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_stream_decode(c.core.h, pp, pl, C.int64_t(time.Now().UnixNano()), &pid, &out, &oErr)
	runtime.KeepAlive(c.core)
	if rc != 0 {
		return 0, nil, rsTakeError(oErr, "stream decode failed")
	}
	res := rsTakeBytes(out)
	if res == nil {
		res = []byte{}
	}
	return uint32(pid), res, nil
}

func (c *rsStreamDataCodec) DecodeBuffer(aadPrefix []byte, payload []byte, headroom int) (uint32, *buf.Buffer, error) {
	pid, decoded, err := c.Decode(aadPrefix, payload)
	if err != nil {
		return 0, nil, err
	}
	return pid, newDataPacketBuffer(headroom, decoded), nil
}

func pkcs7Pad(payload []byte, blockSize int) ([]byte, error) {
	if blockSize <= 0 {
		return nil, E.New("invalid block size")
	}
	pp, pl := rsBytesPtr(payload)
	var out C.HiddifyBuf
	if C.hiddify_ovpn_pkcs7_pad(pp, pl, C.size_t(blockSize), &out) != 0 {
		return nil, E.New("invalid block size")
	}
	return rsTakeBytes(out), nil
}

func pkcs7Unpad(payload []byte, blockSize int) ([]byte, error) {
	pp, pl := rsBytesPtr(payload)
	var out, oErr C.HiddifyBuf
	if C.hiddify_ovpn_pkcs7_unpad(pp, pl, C.size_t(blockSize), &out, &oErr) != 0 {
		return nil, rsTakeError(oErr, "invalid static key payload padding")
	}
	res := rsTakeBytes(out)
	if res == nil {
		return []byte{}, nil
	}
	return res, nil
}

// =========================================================================
// 10. Unified Data Framing (Compression + Fragmentation) & MSS Clamp
//     (replaces data_channel_compression.go and mss_clamp.go)
// =========================================================================

const (
	openVPNLZOCompressByte    = 0x66
	openVPNLZ4CompressByte    = 0x69
	openVPNNoCompressByte     = 0xfa
	openVPNNoCompressByteSwap = 0xfb

	openVPNCompressV2IndicatorByte = 0x50
	openVPNCompressV2SubTypeNone   = 0x00
	openVPNCompressV2SubTypeLZ4    = 0x01

	openVPNLZOMaxDecompressedSize = 1 << 16
	openVPNLZ4MaxDecompressedSize = 1 << 16
	openVPNCompressionThreshold   = 100

	ipHeaderVersionIPv4 = 4
	ipHeaderVersionIPv6 = 6
	ipv4HeaderMinLength = 20
	ipv6HeaderLength    = 40
	ipProtocolTCP       = 6
	udpHeaderLength     = 8
	tcpHeaderMinLength  = 20
)

type rsFramingHandle struct {
	h C.uintptr_t
}

func freeFramingHandle(h C.uintptr_t) {
	if h != 0 {
		C.hiddify_ovpn_framing_free(h)
	}
}

func (f *dataChannelFraming) ensureFramingCoreLocked() *rsFramingHandle {
	if f.framingCore == nil {
		var swapFlag, adaptiveFlag, compOutFlag C.uint8_t
		if f.compression.swap {
			swapFlag = 1
		}
		if f.compression.adaptive {
			adaptiveFlag = 1
		}
		if f.compressOutbound {
			compOutFlag = 1
		}
		h := C.hiddify_ovpn_framing_new(
			C.uint8_t(f.compression.algorithm),
			swapFlag,
			adaptiveFlag,
			compOutFlag,
			C.int32_t(f.fragmentSize),
			C.uint32_t(f.outgoingSequence),
			C.int64_t(f.reassemblyTimeout),
			C.size_t(f.reassemblyMaxBytes),
			C.size_t(f.reassemblyMaxPacketBytes),
		)
		c := &rsFramingHandle{h: h}
		runtime.AddCleanup(c, freeFramingHandle, h)
		f.framingCore = c
	} else {
		C.hiddify_ovpn_framing_set_limits(
			f.framingCore.h,
			C.int64_t(f.reassemblyTimeout),
			C.size_t(f.reassemblyMaxBytes),
			C.size_t(f.reassemblyMaxPacketBytes),
		)
	}
	return f.framingCore
}

func (f *dataChannelFraming) rsEncode(payload []byte, fragmentSize int) ([][]byte, error) {
	f.access.Lock()
	defer f.access.Unlock()
	c := f.ensureFramingCoreLocked()
	pp, pl := rsBytesPtr(payload)
	var outPacked, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_framing_encode(
		c.h,
		pp,
		pl,
		C.int32_t(fragmentSize),
		C.int64_t(time.Now().UnixNano()),
		&outPacked,
		&oErr,
	)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, rsTakeError(oErr, "encode data framing")
	}
	packed := rsTakeBytes(outPacked)
	var frags [][]byte
	off := 0
	for off+4 <= len(packed) {
		n := int(binary.LittleEndian.Uint32(packed[off : off+4]))
		off += 4
		if off+n > len(packed) {
			break
		}
		frags = append(frags, append([]byte{}, packed[off:off+n]...))
		off += n
	}
	return frags, nil
}

func (f *dataChannelFraming) rsDecode(payload []byte) ([]byte, bool, error) {
	f.access.Lock()
	defer f.access.Unlock()
	c := f.ensureFramingCoreLocked()
	pp, pl := rsBytesPtr(payload)
	var complete C.uint8_t
	var outBuf, oErr C.HiddifyBuf
	rc := C.hiddify_ovpn_framing_decode(
		c.h,
		pp,
		pl,
		C.int64_t(time.Now().UnixNano()),
		&complete,
		&outBuf,
		&oErr,
	)
	runtime.KeepAlive(c)
	if rc != 0 {
		return nil, false, rsTakeError(oErr, "decode data framing")
	}
	if complete == 0 {
		return nil, false, nil
	}
	res := rsTakeBytes(outBuf)
	if res == nil {
		res = []byte{}
	}
	return res, true, nil
}

func decompressLZ4Block(compressedBlock []byte) ([]byte, error) {
	ip, il := rsBytesPtr(compressedBlock)
	var out, oErr C.HiddifyBuf
	if C.hiddify_ovpn_lz4_decompress_block(ip, il, &out, &oErr) != 0 {
		return nil, rsTakeError(oErr, "lz4 block decompression failed")
	}
	return rsTakeBytes(out), nil
}

type mssClamp struct {
	enabled            bool
	maximumSegmentSize uint16
}

func (c mssClamp) Apply(packet []byte) []byte {
	if !c.enabled || len(packet) == 0 {
		return packet
	}
	clonedPacket := append([]byte{}, packet...)
	if !c.ApplyInPlace(clonedPacket) {
		return packet
	}
	return clonedPacket
}

func (c mssClamp) ApplyInPlace(packet []byte) bool {
	if !c.enabled || len(packet) == 0 {
		return false
	}
	return C.hiddify_ovpn_mss_clamp_in_place(
		(*C.uint8_t)(unsafe.Pointer(&packet[0])),
		C.size_t(len(packet)),
		C.uint16_t(c.maximumSegmentSize),
	) != 0
}
