package openvpn

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"net"
	"testing"
	"time"

	"github.com/anchore/go-lzo"
	"github.com/sagernet/sing-openvpn/proto"
)

func refPHash(newHash func() hash.Hash, secret, seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen)
	m := hmac.New(newHash, secret)
	m.Write(seed)
	a := m.Sum(nil)
	for len(out) < outLen {
		m2 := hmac.New(newHash, secret)
		m2.Write(a)
		m2.Write(seed)
		out = append(out, m2.Sum(nil)...)
		if len(out) >= outLen {
			break
		}
		m3 := hmac.New(newHash, secret)
		m3.Write(a)
		a = m3.Sum(nil)
	}
	return out[:outLen]
}

func refTLS1PRF(secret, seed []byte, outLen int) []byte {
	half := len(secret) / 2
	split := half + (len(secret) & 1)
	a := refPHash(md5.New, secret[:split], seed, outLen)
	b := refPHash(sha1.New, secret[half:half+split], seed, outLen)
	for i := range a {
		a[i] ^= b[i]
	}
	return a
}

func TestH_RustPRFAndKeyMethod2Equivalence(t *testing.T) {
	pm := bytes.Repeat([]byte{0x42}, 48)
	r1 := bytes.Repeat([]byte{0x11}, 32)
	r2 := bytes.Repeat([]byte{0x22}, 32)
	sr1 := bytes.Repeat([]byte{0x33}, 32)
	sr2 := bytes.Repeat([]byte{0x44}, 32)
	csid := proto.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	ssid := proto.SessionID{8, 7, 6, 5, 4, 3, 2, 1}

	gotPRF := openvpnTLS1PRF(pm, append([]byte("OpenVPN master secret"), append(r1, sr1...)...), 48)
	wantPRF := refTLS1PRF(pm, append([]byte("OpenVPN master secret"), append(r1, sr1...)...), 48)
	if !bytes.Equal(gotPRF, wantPRF) {
		t.Fatalf("TLS1 PRF mismatch: got %x want %x", gotPRF, wantPRF)
	}

	km := deriveTLSKeyMaterialPRF(pm, r1, sr1, r2, sr2, csid, ssid)
	if len(km) != 256 {
		t.Fatalf("km len = %d", len(km))
	}

	msg := tlsKeyMethodMessage{
		OptionsString: "V4,dev-type tun,cipher AES-256-GCM",
		Username:      "alice",
		Password:      "hunter2",
		PeerInfo:      "IV_VER=2.6.14\nIV_PROTO=10\n",
		KeySource:     tlsKeyMethodKeySource{PreMaster: pm, Random1: r1, Random2: r2},
	}
	wire, err := buildTLSKeyMethod2Payload(false, msg)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseTLSKeyMethod2Payload(wire, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.KeySource.PreMaster, pm) || parsed.Username != "alice" || parsed.Password != "hunter2" || parsed.PeerInfo != msg.PeerInfo {
		t.Fatalf("km2 roundtrip mismatch: %+v", parsed)
	}
}

func TestH_RustLZOInteropWithGoLZO(t *testing.T) {
	payloads := [][]byte{
		[]byte("short"),
		bytes.Repeat([]byte("OpenVPN-Rust-LZO-Block-"), 150),
		func() []byte {
			b := make([]byte, 4096)
			for i := range b {
				b[i] = byte((i*17 + i/13) & 0xff)
			}
			return b
		}(),
	}
	for _, p := range payloads {
		comp := compressLZOBlock(p)
		// Verify Go anchore/go-lzo decompresses Rust output identically
		goOut := make([]byte, 65536)
		n, err := lzo.Decompress(comp, goOut)
		if err != nil {
			t.Fatalf("go-lzo decompress failed: %v", err)
		}
		if !bytes.Equal(goOut[:n], p) {
			t.Fatalf("go-lzo decompress mismatch")
		}
		// Verify Rust decompresses identically too
		rsOut, err := decompressLZOBlock(comp)
		if err != nil {
			t.Fatalf("rust lzo decompress failed: %v", err)
		}
		if !bytes.Equal(rsOut, p) {
			t.Fatalf("rust lzo decompress mismatch")
		}
	}
}

func TestH_RustControlWrapAndCryptV2(t *testing.T) {
	mat := make([]byte, 256)
	for i := range mat {
		mat[i] = byte(i)
	}
	staticMat := Material{Content: mat}

	// tls-auth roundtrip + replay rejection
	cliAuth, err := newControlAuthCodecWithAuth(staticMat, 0, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	srvAuth, err := newControlAuthCodecWithAuth(staticMat, 1, "SHA256")
	if err != nil {
		t.Fatal(err)
	}
	rawPkt := []byte{0x38, 1, 2, 3, 4, 5, 6, 7, 8, 'h', 'e', 'l', 'l', 'o'}
	enc := cliAuth.encodeControlPacket(rawPkt)
	dec, ok := srvAuth.decodeControlPacket(enc)
	if !ok || !bytes.Equal(dec, rawPkt) {
		t.Fatalf("tls-auth roundtrip failed")
	}
	if _, ok := srvAuth.decodeControlPacket(enc); ok {
		t.Fatalf("tls-auth replay should be rejected")
	}

	// tls-crypt roundtrip
	cliCrypt, err := newControlCryptCodecFromMaterial(mat, 0)
	if err != nil {
		t.Fatal(err)
	}
	srvCrypt, err := newControlCryptCodecFromMaterial(mat, 1)
	if err != nil {
		t.Fatal(err)
	}
	enc2 := cliCrypt.encodeControlPacket(rawPkt)
	dec2, ok := srvCrypt.decodeControlPacket(enc2)
	if !ok || !bytes.Equal(dec2, rawPkt) {
		t.Fatalf("tls-crypt roundtrip failed")
	}

	// tls-crypt-v2 unwrap equivalence (encrypt with Go stdlib AES-256-CTR + HMAC-SHA256, unwrap in Rust)
	serverKey := make([]byte, 128)
	for i := range serverKey {
		serverKey[i] = byte(0xa0 ^ i)
	}
	clientKeyPlain := make([]byte, 256)
	for i := range clientKeyPlain {
		clientKeyPlain[i] = byte(0x55 ^ i)
	}
	totalLen := uint16(32 + len(clientKeyPlain) + 2)
	var lenBytes [2]byte
	binary.BigEndian.PutUint16(lenBytes[:], totalLen)
	m := hmac.New(sha256.New, serverKey[64:96])
	m.Write(lenBytes[:])
	m.Write(clientKeyPlain)
	tag := m.Sum(nil)
	blk, _ := aes.NewCipher(serverKey[:32])
	ct := make([]byte, len(clientKeyPlain))
	cipher.NewCTR(blk, tag[:16]).XORKeyStream(ct, clientKeyPlain)
	wrapped := append(append(append([]byte{}, tag...), ct...), lenBytes[:]...)

	unwrapped, err := unwrapTLSCryptV2ClientKey(wrapped, serverKey)
	if err != nil {
		t.Fatalf("unwrapTLSCryptV2ClientKey: %v", err)
	}
	if !bytes.Equal(unwrapped, clientKeyPlain) {
		t.Fatalf("tls-crypt-v2 unwrap mismatch")
	}
}

func TestH_RustDataCodecsAndFragmentAndPacket(t *testing.T) {
	km := make([]byte, 256)
	for i := range km {
		km[i] = byte((i*31 + 7) & 0xff)
	}

	// AEAD
	for _, c := range []string{"AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"} {
		var cli, srv dataCodec
		var err error
		if c == "CHACHA20-POLY1305" {
			cli, err = newTLSChaCha20Poly1305DataCodec(km, false, 64, 15*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			srv, err = newTLSChaCha20Poly1305DataCodec(km, true, 64, 15*time.Second)
		} else {
			cli, err = newTLSGCMDataCodec(km, false, c, 64, 15*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			srv, err = newTLSGCMDataCodec(km, true, c, 64, 15*time.Second)
		}
		if err != nil {
			t.Fatal(err)
		}
		aad := []byte{0x48, 0x00, 0x00, 0x01}
		enc, err := cli.Encode(1, aad, []byte("aead-payload"))
		if err != nil {
			t.Fatalf("%s encode: %v", c, err)
		}
		pid, dec, err := srv.Decode(aad, enc)
		if err != nil || pid != 1 || string(dec) != "aead-payload" {
			t.Fatalf("%s decode: pid=%d dec=%q err=%v", c, pid, dec, err)
		}
	}

	// CBC & Stream
	for _, c := range []string{"AES-128-CBC", "AES-256-CBC", "NONE"} {
		cli, err := newTLSCBCDataCodec(km, false, c, "SHA256", 64, 15*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := newTLSCBCDataCodec(km, true, c, "SHA256", 64, 15*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := cli.Encode(9, nil, []byte("cbc-payload"))
		if err != nil {
			t.Fatal(err)
		}
		pid, dec, err := srv.Decode(nil, enc)
		if err != nil || pid != 9 || string(dec) != "cbc-payload" {
			t.Fatalf("%s decode mismatch: %v", c, err)
		}
	}
	for _, c := range []string{"AES-128-CFB", "AES-256-OFB"} {
		cli, err := newTLSStreamDataCodec(km, false, c, "SHA1", 64, 15*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := newTLSStreamDataCodec(km, true, c, "SHA1", 64, 15*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := cli.Encode(5, nil, []byte("stream-payload-1234567890"))
		if err != nil {
			t.Fatal(err)
		}
		pid, dec, err := srv.Decode(nil, enc)
		if err != nil || pid != 5 || string(dec) != "stream-payload-1234567890" {
			t.Fatalf("%s decode mismatch: %v", c, err)
		}
	}

	// Fragmentation
	fEnc := newDataChannelFraming(compressionSettings{}, 200, allowCompressionYes)
	fDec := newDataChannelFraming(compressionSettings{}, 200, allowCompressionYes)
	big := bytes.Repeat([]byte("FRAG"), 200)
	frags, err := fEnc.Encode(big, 200)
	if err != nil || len(frags) < 4 {
		t.Fatalf("frag encode: len=%d err=%v", len(frags), err)
	}
	var got []byte
	for i := len(frags) - 1; i >= 0; i-- {
		out, complete, err := fDec.Decode(frags[i])
		if err != nil {
			t.Fatalf("frag decode %d: %v", i, err)
		}
		if complete {
			got = out
		}
	}
	if !bytes.Equal(got, big) {
		t.Fatalf("frag reassembly mismatch")
	}

	// SessionID HMAC
	signer, err := newSessionIDHMACSigner()
	if err != nil {
		t.Fatal(err)
	}
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 1194}
	csid := proto.SessionID{9, 8, 7, 6, 5, 4, 3, 2}
	now := time.Now().Unix()
	ssid := signer.deriveSessionIDAt(csid, addr, now, 0)
	if !signer.validateAt(csid, addr, ssid, now) {
		t.Fatalf("session id hmac validate failed")
	}

	// proto.Packet roundtrip
	pkt := &proto.Packet{
		Opcode:            proto.OpcodeControlV1,
		KeyID:             2,
		LocalSessionID:    csid,
		AcknowledgmentIDs: []proto.PacketID{1, 2, 3},
		RemoteSessionID:   ssid,
		ID:                42,
		Payload:           []byte("control-payload"),
	}
	raw, err := pkt.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := proto.ParsePacket(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Opcode != pkt.Opcode || parsed.KeyID != pkt.KeyID || parsed.ID != pkt.ID || len(parsed.AcknowledgmentIDs) != 3 || !bytes.Equal(parsed.Payload, pkt.Payload) {
		t.Fatalf("packet roundtrip mismatch: %+v", parsed)
	}
}
