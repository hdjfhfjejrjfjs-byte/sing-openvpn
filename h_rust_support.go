package openvpn

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/RyuaNerin/go-krypto/aria"
	"github.com/RyuaNerin/go-krypto/seed"
	camellia "github.com/dgryski/go-camellia"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/tjfoc/gmsm/sm4"
	"golang.org/x/crypto/blowfish"  //nolint:staticcheck
	"golang.org/x/crypto/cast5"     //nolint:staticcheck
	"golang.org/x/crypto/ripemd160" //nolint:staticcheck
)

// --- Key-Method non-crypto option/peer-info helpers ---

const (
	tlsKeyMethod2 = 2

	tlsIVProtoDataV2        = 1 << 1
	tlsIVProtoRequestPush   = 1 << 2
	tlsIVProtoTLSKeyExport  = 1 << 3
	tlsIVProtoAuthPendingKW = 1 << 4
	tlsIVProtoNCPP2P        = 1 << 5
	tlsIVProtoCCExitNotify  = 1 << 7
	tlsIVProtoAuthFailTemp  = 1 << 8

	tlsPRFMasterSecretLabel  = "OpenVPN master secret"
	tlsPRFKeyExpansionLabel  = "OpenVPN key expansion"
	tlsPRFMasterSecretLength = 48
	tlsPRFKeyMaterialLength  = 256
)

const tlsAdvertisedVersion = "2.6.14"

type tlsKeyMethodMessage struct {
	OptionsString string
	Username      string
	Password      string
	PeerInfo      string
	KeySource     tlsKeyMethodKeySource
}

type tlsKeyMethodKeySource struct {
	PreMaster []byte
	Random1   []byte
	Random2   []byte
}

func generateTLSKeyMethodKeySource(isClient bool) (tlsKeyMethodKeySource, error) {
	keySource := tlsKeyMethodKeySource{}
	keySource.Random1 = make([]byte, 32)
	if _, err := rand.Read(keySource.Random1); err != nil {
		return tlsKeyMethodKeySource{}, err
	}
	keySource.Random2 = make([]byte, 32)
	if _, err := rand.Read(keySource.Random2); err != nil {
		return tlsKeyMethodKeySource{}, err
	}
	if isClient {
		keySource.PreMaster = make([]byte, 48)
		if _, err := rand.Read(keySource.PreMaster); err != nil {
			return tlsKeyMethodKeySource{}, err
		}
	}
	return keySource, nil
}

func buildTLSOptionsStringWithMTU(protocol string, isClient bool, tlsAuthEnabled bool, compression compressionSettings, cipherName string, authName string, tunMTU uint32) string {
	if tunMTU == 0 {
		tunMTU = 1500
	}
	linkMTU := tunMTU + 50
	var builder strings.Builder
	builder.WriteString("V4,dev-type tun,link-mtu ")
	builder.WriteString(strconv.FormatUint(uint64(linkMTU), 10))
	builder.WriteString(",tun-mtu ")
	builder.WriteString(strconv.FormatUint(uint64(tunMTU), 10))
	builder.WriteString(",proto ")
	builder.WriteString(tlsProtoName(protocol, isClient))
	if compression.framingEnabled() {
		builder.WriteString(",comp-lzo")
	}
	resolvedCipher := cipherName
	if resolvedCipher == "" {
		resolvedCipher = "AES-256-GCM"
	}
	builder.WriteString(",cipher ")
	builder.WriteString(resolvedCipher)
	resolvedAuth := authName
	if resolvedAuth == "" {
		resolvedAuth = "SHA1"
	}
	builder.WriteString(",auth ")
	builder.WriteString(resolvedAuth)
	if keySize, err := tlsCipherKeyBits(resolvedCipher); err == nil {
		builder.WriteString(",keysize ")
		builder.WriteString(keySize)
	}
	if tlsAuthEnabled {
		builder.WriteString(",tls-auth")
	}
	builder.WriteString(",key-method 2,")
	if isClient {
		builder.WriteString("tls-client")
	} else {
		builder.WriteString("tls-server")
	}
	return builder.String()
}

func buildTLSPeerInfo(options ClientOptions, requestPush bool) string {
	dataCiphers := tlsAdvertisedDataCiphers(options.DataChannel.Ciphers)
	ivProto := tlsIVProtoDataV2 | tlsIVProtoTLSKeyExport | tlsIVProtoCCExitNotify
	if requestPush {
		ivProto |= tlsIVProtoRequestPush | tlsIVProtoAuthPendingKW | tlsIVProtoAuthFailTemp
	} else {
		ivProto |= tlsIVProtoNCPP2P
	}
	var builder strings.Builder
	builder.WriteString("IV_VER=")
	builder.WriteString(tlsAdvertisedVersion)
	builder.WriteString("\nIV_PLAT=")
	builder.WriteString(tlsAdvertisedPlatform(runtime.GOOS))
	builder.WriteString("\n")
	if tlsSupportsNCPv2(dataCiphers) {
		builder.WriteString("IV_NCP=2\n")
	}
	builder.WriteString("IV_CIPHERS=")
	builder.WriteString(strings.Join(dataCiphers, ":"))
	builder.WriteString("\nIV_PROTO=")
	builder.WriteString(strconv.Itoa(ivProto))
	builder.WriteString("\n")
	if requestPush {
		builder.WriteString("IV_SSO=webauth,openurl,crtext\n")
		tunMTU := options.DataChannel.MTU
		if tunMTU == 0 {
			tunMTU = 1500
		}
		builder.WriteString("IV_MTU=")
		builder.WriteString(strconv.FormatUint(uint64(tunMTU), 10))
		builder.WriteString("\n")
	}
	builder.WriteString("IV_LZ4=1\nIV_LZ4v2=1\n")
	compression, _ := resolveCompressionSettings(options.DataChannel.Compression, options.DataChannel.CompressionLZO)
	allowCompression, _ := resolveEffectiveAllowCompressionPolicy(options.DataChannel.AllowCompression, compression)
	if allowCompression != allowCompressionStubOnly {
		builder.WriteString("IV_LZO=1\n")
	} else {
		builder.WriteString("IV_LZO_STUB=1\n")
	}
	builder.WriteString("IV_COMP_STUB=1\nIV_COMP_STUBv2=1\nIV_TCPNL=1\n")
	return builder.String()
}

func tlsAdvertisedPlatform(operatingSystem string) string {
	switch strings.ToLower(strings.TrimSpace(operatingSystem)) {
	case "linux":
		return "linux"
	case "darwin", "ios":
		return "mac"
	case "windows":
		return "win"
	case "freebsd":
		return "freebsd"
	case "netbsd":
		return "netbsd"
	case "openbsd":
		return "openbsd"
	case "solaris":
		return "solaris"
	case "android":
		return "android"
	default:
		return "linux"
	}
}

func buildTLSServerPeerInfo(options ServerOptions) string {
	ivProto := tlsIVProtoDataV2 | tlsIVProtoTLSKeyExport | tlsIVProtoCCExitNotify
	var builder strings.Builder
	builder.WriteString("IV_PROTO=")
	builder.WriteString(strconv.Itoa(ivProto))
	builder.WriteString("\n")
	serverCiphers := tlsAdvertisedDataCiphers(options.DataChannel.Ciphers)
	if tlsSupportsNCPv2(serverCiphers) {
		builder.WriteString("IV_NCP=2\n")
	}
	if len(serverCiphers) > 0 {
		builder.WriteString("IV_CIPHERS=")
		builder.WriteString(strings.Join(serverCiphers, ":"))
		builder.WriteString("\n")
	}
	return builder.String()
}

func peerInfoIVProto(peerInfo string) (int, bool) {
	for line := range strings.SplitSeq(peerInfo, "\n") {
		trimmedLine := strings.TrimRight(line, "\r")
		if !strings.HasPrefix(trimmedLine, "IV_PROTO=") {
			continue
		}
		parsedValue, err := strconv.Atoi(strings.TrimPrefix(trimmedLine, "IV_PROTO="))
		if err != nil {
			return 0, false
		}
		return parsedValue, true
	}
	return 0, false
}

func peerSupportsIVProtoFlag(peerInfo string, flag int) bool {
	ivProto, found := peerInfoIVProto(peerInfo)
	if !found {
		return false
	}
	return ivProto&flag != 0
}

func peerInfoMTU(peerInfo string) (uint32, bool) {
	for line := range strings.SplitSeq(peerInfo, "\n") {
		trimmedLine := strings.TrimRight(line, "\r")
		if !strings.HasPrefix(trimmedLine, "IV_MTU=") {
			continue
		}
		parsedValue, err := strconv.ParseUint(strings.TrimPrefix(trimmedLine, "IV_MTU="), 10, 32)
		if err != nil || parsedValue == 0 {
			return 0, false
		}
		return uint32(parsedValue), true
	}
	return 0, false
}

func normalizeTLSControlMessage(payload []byte) string {
	trimmedPayload := payload
	if nullIndex := bytes.IndexByte(trimmedPayload, 0); nullIndex >= 0 {
		trimmedPayload = trimmedPayload[:nullIndex]
	}
	return strings.TrimSpace(string(trimmedPayload))
}

func tlsAdvertisedDataCiphers(dataCiphers []string) []string {
	if len(dataCiphers) == 0 {
		return []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"}
	}
	return append([]string(nil), dataCiphers...)
}

func tlsValidateServerPushedCipher(options ClientOptions, pushedCipher string) (string, error) {
	trimmedCipher := strings.TrimSpace(pushedCipher)
	if trimmedCipher == "" {
		return "", nil
	}
	if strings.EqualFold(options.DataChannel.FallbackCipher, trimmedCipher) {
		return options.DataChannel.FallbackCipher, nil
	}
	advertised := tlsAdvertisedDataCiphers(options.DataChannel.Ciphers)
	for _, candidate := range advertised {
		if strings.EqualFold(candidate, trimmedCipher) {
			return candidate, nil
		}
	}
	return "", E.New("negotiated cipher not allowed - ", trimmedCipher, " not in ", strings.Join(advertised, ":"))
}

func tlsSupportsNCPv2(dataCiphers []string) bool {
	hasAES128GCM := false
	hasAES256GCM := false
	for _, dataCipher := range dataCiphers {
		switch dataCipher {
		case "AES-128-GCM":
			hasAES128GCM = true
		case "AES-256-GCM":
			hasAES256GCM = true
		}
	}
	return hasAES128GCM && hasAES256GCM
}

func tlsCipherKeyBits(cipherName string) (string, error) {
	switch cipherName {
	case "AES-128-GCM", "AES-128-CBC", "AES-128-CFB", "AES-128-OFB",
		"ARIA-128-CBC", "ARIA-128-CFB", "ARIA-128-OFB",
		"CAMELLIA-128-CBC", "CAMELLIA-128-CFB", "CAMELLIA-128-OFB",
		"SEED-CBC", "SEED-CFB", "SEED-OFB", "SM4-CBC", "SM4-CFB", "SM4-OFB":
		return "128", nil
	case "AES-192-GCM", "AES-192-CBC", "AES-192-CFB", "AES-192-OFB",
		"ARIA-192-CBC", "ARIA-192-CFB", "ARIA-192-OFB",
		"CAMELLIA-192-CBC", "CAMELLIA-192-CFB", "CAMELLIA-192-OFB":
		return "192", nil
	case "AES-256-GCM", "AES-256-CBC", "AES-256-CFB", "AES-256-OFB",
		"ARIA-256-CBC", "ARIA-256-CFB", "ARIA-256-OFB",
		"CAMELLIA-256-CBC", "CAMELLIA-256-CFB", "CAMELLIA-256-OFB":
		return "256", nil
	case "CHACHA20-POLY1305":
		return "256", nil
	case "BF-CBC", "BF-CFB", "BF-OFB", "CAST5-CBC", "CAST5-CFB", "CAST5-OFB":
		return "128", nil
	case "DES-CBC", "DES-CFB", "DES-OFB":
		return "64", nil
	case "DES-EDE-CBC", "DES-EDE-CFB", "DES-EDE-OFB":
		return "128", nil
	case "DES-EDE3-CBC", "DES-EDE3-CFB", "DES-EDE3-OFB":
		return "192", nil
	case "NONE":
		return "0", nil
	default:
		return "", E.New("unsupported cipher")
	}
}

func tlsProtoName(protocol string, isClient bool) string {
	switch protocol {
	case "udp", "udp4":
		return "UDPv4"
	case "udp6":
		return "UDPv6"
	case "tcp", "tcp4":
		if isClient {
			return "TCPv4_CLIENT"
		}
		return "TCPv4_SERVER"
	case "tcp6":
		if isClient {
			return "TCPv6_CLIENT"
		}
		return "TCPv6_SERVER"
	default:
		return "UDPv4"
	}
}

// --- Legacy/exotic cipher & RIPEMD160 fallback (BF, CAST5, DES, 3DES, ARIA, Camellia, SEED, SM4) ---

type staticKeySlot struct {
	cipherKey []byte
	hmacKey   []byte
}

func resolveStaticKeyDirection(keyDirection int) (int, int, int) {
	if keyDirection == 1 || keyDirection == 2 {
		return 1, 0, 1
	}
	if keyDirection < 0 {
		return 0, 0, 1
	}
	return 0, 1, 0
}

func splitStaticKeyMaterial(staticKeyMaterial []byte) []staticKeySlot {
	return []staticKeySlot{
		{
			cipherKey: append([]byte{}, staticKeyMaterial[0:64]...),
			hmacKey:   append([]byte{}, staticKeyMaterial[64:128]...),
		},
		{
			cipherKey: append([]byte{}, staticKeyMaterial[128:192]...),
			hmacKey:   append([]byte{}, staticKeyMaterial[192:256]...),
		},
	}
}

func staticCipherKeySize(cipherName string) (int, error) {
	switch cipherName {
	case "BF-CBC", "DES-EDE-CBC", "CAST5-CBC", "AES-128-CBC",
		"ARIA-128-CBC", "CAMELLIA-128-CBC", "SEED-CBC", "SM4-CBC":
		return 16, nil
	case "DES-CBC":
		return 8, nil
	case "DES-EDE3-CBC", "AES-192-CBC", "ARIA-192-CBC", "CAMELLIA-192-CBC":
		return 24, nil
	case "AES-256-CBC", "ARIA-256-CBC", "CAMELLIA-256-CBC":
		return 32, nil
	case "NONE":
		return 0, nil
	default:
		return 0, E.New("unsupported static key cipher")
	}
}

func newStaticCipherBlock(cipherName string, keyMaterial []byte, keySize int) (cipher.Block, error) {
	if cipherName == "NONE" {
		return nil, nil
	}
	if keySize <= 0 || keySize > len(keyMaterial) {
		return nil, E.New("invalid static key cipher key size")
	}
	cipherKey := make([]byte, keySize)
	copy(cipherKey, keyMaterial[:keySize])
	switch cipherName {
	case "BF-CBC":
		return blowfish.NewCipher(cipherKey)
	case "DES-CBC":
		return des.NewCipher(cipherKey)
	case "DES-EDE-CBC":
		expanded := make([]byte, 24)
		copy(expanded, cipherKey)
		copy(expanded[16:], cipherKey[:8])
		return des.NewTripleDESCipher(expanded)
	case "DES-EDE3-CBC":
		return des.NewTripleDESCipher(cipherKey)
	case "CAST5-CBC":
		return cast5.NewCipher(cipherKey)
	case "AES-128-CBC", "AES-192-CBC", "AES-256-CBC":
		return aes.NewCipher(cipherKey)
	case "ARIA-128-CBC", "ARIA-192-CBC", "ARIA-256-CBC":
		return aria.NewCipher(cipherKey)
	case "CAMELLIA-128-CBC", "CAMELLIA-192-CBC", "CAMELLIA-256-CBC":
		return camellia.New(cipherKey)
	case "SEED-CBC":
		return seed.NewCipher(cipherKey)
	case "SM4-CBC":
		return sm4.NewCipher(cipherKey)
	default:
		return nil, E.New("unsupported static key cipher")
	}
}

func staticHMACFactory(authName string) (func() hash.Hash, int, error) {
	switch authName {
	case "", "SHA1":
		return sha1.New, sha1.Size, nil
	case "SHA224":
		return sha256.New224, sha256.Size224, nil
	case "SHA256":
		return sha256.New, sha256.Size, nil
	case "SHA384":
		return sha512.New384, sha512.Size384, nil
	case "SHA512":
		return sha512.New, sha512.Size, nil
	case "RIPEMD160":
		return ripemd160.New, ripemd160.Size, nil
	case "MD5":
		return md5.New, md5.Size, nil
	case "NONE":
		return nil, 0, nil
	default:
		return nil, 0, E.New("unsupported static key auth")
	}
}

func newControlAuthCodecFallback(staticKeyMaterial []byte, keyDirection int, authName string) (*controlAuthCodec, error) {
	hashFactory, digestSize, err := staticHMACFactory(authName)
	if err != nil {
		return nil, err
	}
	if hashFactory == nil || digestSize <= 0 {
		return nil, E.New("tls-auth requires a non-NONE auth algorithm")
	}
	keySlots := splitStaticKeyMaterial(staticKeyMaterial)
	sendIdx, recvIdx, fbIdx := resolveStaticKeyDirection(keyDirection)
	sendKey := append([]byte{}, keySlots[sendIdx].hmacKey[:digestSize]...)
	receiveKeys := [][]byte{append([]byte{}, keySlots[recvIdx].hmacKey[:digestSize]...)}
	if fbIdx >= 0 && fbIdx != recvIdx {
		receiveKeys = append(receiveKeys, append([]byte{}, keySlots[fbIdx].hmacKey[:digestSize]...))
	}
	return &controlAuthCodec{
		sendKey:      sendKey,
		receiveKeys:  receiveKeys,
		receiveState: newReplayWindow(defaultReplayWindowSize, defaultReplayWindowTime),
		hashFactory:  hashFactory,
		digestSize:   digestSize,
	}, nil
}

type legacyCbcCandidate struct {
	block   cipher.Block
	hmacKey []byte
}

type legacyCbcCodec struct {
	isStatic        bool
	sendBlock       cipher.Block
	sendHMACKey     []byte
	recvCandidates  []legacyCbcCandidate
	hashFactory     func() hash.Hash
	hmacSize        int
	sendTimestamp   uint32
	replayWindow    *replayWindow
}

func newTLSCBCDataCodecFallback(keyMaterial []byte, server bool, cipherName, authName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	if len(keyMaterial) < 256 {
		return nil, E.New("invalid tls key material")
	}
	keySlots := splitStaticKeyMaterial(keyMaterial)
	sendSlot, recvSlot := tlsDataKeySlots(keySlots, server)
	keySize, err := staticCipherKeySize(cipherName)
	if err != nil {
		return nil, err
	}
	hashFactory, hmacSize, err := staticHMACFactory(authName)
	if err != nil {
		return nil, err
	}
	sendBlk, err := newStaticCipherBlock(cipherName, sendSlot.cipherKey, keySize)
	if err != nil {
		return nil, err
	}
	recvBlk, err := newStaticCipherBlock(cipherName, recvSlot.cipherKey, keySize)
	if err != nil {
		return nil, err
	}
	var sh, rh []byte
	if hmacSize > 0 {
		sh = append([]byte{}, sendSlot.hmacKey[:hmacSize]...)
		rh = append([]byte{}, recvSlot.hmacKey[:hmacSize]...)
	}
	return &legacyCbcCodec{
		sendBlock:      sendBlk,
		sendHMACKey:    sh,
		recvCandidates: []legacyCbcCandidate{{block: recvBlk, hmacKey: rh}},
		hashFactory:    hashFactory,
		hmacSize:       hmacSize,
		replayWindow:   newReplayWindow(replayWindowSize, replayWindowTime),
	}, nil
}

func newStaticKeyDataCodecFallback(staticKeyMaterial []byte, keyDirection int, cipherName, authName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	keySize, err := staticCipherKeySize(cipherName)
	if err != nil {
		return nil, err
	}
	hashFactory, hmacSize, err := staticHMACFactory(authName)
	if err != nil {
		return nil, err
	}
	keySlots := splitStaticKeyMaterial(staticKeyMaterial)
	sendIdx, recvIdx, fbIdx := resolveStaticKeyDirection(keyDirection)
	sendBlk, err := newStaticCipherBlock(cipherName, keySlots[sendIdx].cipherKey, keySize)
	if err != nil {
		return nil, err
	}
	recvBlk, err := newStaticCipherBlock(cipherName, keySlots[recvIdx].cipherKey, keySize)
	if err != nil {
		return nil, err
	}
	var sh, rh []byte
	if hmacSize > 0 {
		sh = append([]byte{}, keySlots[sendIdx].hmacKey[:hmacSize]...)
		rh = append([]byte{}, keySlots[recvIdx].hmacKey[:hmacSize]...)
	}
	cands := []legacyCbcCandidate{{block: recvBlk, hmacKey: rh}}
	if fbIdx >= 0 && fbIdx != recvIdx {
		fbBlk, err := newStaticCipherBlock(cipherName, keySlots[fbIdx].cipherKey, keySize)
		if err != nil {
			return nil, err
		}
		var fh []byte
		if hmacSize > 0 {
			fh = append([]byte{}, keySlots[fbIdx].hmacKey[:hmacSize]...)
		}
		cands = append(cands, legacyCbcCandidate{block: fbBlk, hmacKey: fh})
	}
	return &legacyCbcCodec{
		isStatic:       true,
		sendBlock:      sendBlk,
		sendHMACKey:    sh,
		recvCandidates: cands,
		hashFactory:    hashFactory,
		hmacSize:       hmacSize,
		sendTimestamp:  uint32(time.Now().Unix()),
		replayWindow:   newReplayWindow(replayWindowSize, replayWindowTime),
	}, nil
}

func (c *legacyCbcCodec) EncodedLength(payloadLength int) int {
	hdr := 4
	if c.isStatic {
		hdr = 8
	}
	plainLen := hdr + payloadLength
	protected := plainLen
	if c.sendBlock != nil {
		bs := c.sendBlock.BlockSize()
		protected = bs + ((plainLen/bs)+1)*bs
	}
	return c.hmacSize + protected
}

func (c *legacyCbcCodec) Encode(packetID uint32, aadPrefix []byte, payload []byte) ([]byte, error) {
	_ = aadPrefix
	if packetID == 0 {
		return nil, E.New("invalid data packet id")
	}
	hdr := 4
	if c.isStatic {
		hdr = 8
	}
	plain := make([]byte, hdr+len(payload))
	binary.BigEndian.PutUint32(plain[:4], packetID)
	if c.isStatic {
		binary.BigEndian.PutUint32(plain[4:8], c.sendTimestamp)
	}
	copy(plain[hdr:], payload)
	protected := plain
	if c.sendBlock != nil {
		bs := c.sendBlock.BlockSize()
		padded, err := pkcs7Pad(plain, bs)
		if err != nil {
			return nil, err
		}
		iv := make([]byte, bs)
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
		ct := make([]byte, len(padded))
		cipher.NewCBCEncrypter(c.sendBlock, iv).CryptBlocks(ct, padded)
		protected = append(iv, ct...)
	}
	if c.hmacSize > 0 {
		mac := hmac.New(c.hashFactory, c.sendHMACKey)
		mac.Write(protected)
		return append(mac.Sum(nil), protected...), nil
	}
	return protected, nil
}

func (c *legacyCbcCodec) EncodeBuffer(packetID uint32, aadPrefix []byte, payload *buf.Buffer) (*buf.Buffer, error) {
	enc, err := c.Encode(packetID, aadPrefix, payload.Bytes())
	if err != nil {
		payload.Release()
		return nil, err
	}
	out := buf.NewSize(payload.Start() + len(enc))
	out.Resize(payload.Start(), 0)
	_, _ = out.Write(enc)
	payload.Release()
	return out, nil
}

func (c *legacyCbcCodec) Decode(aadPrefix []byte, payload []byte) (uint32, []byte, error) {
	_ = aadPrefix
	var lastErr error
	for _, cand := range c.recvCandidates {
		protected := payload
		if c.hmacSize > 0 {
			if len(protected) < c.hmacSize {
				lastErr = E.New("invalid tls data packet")
				continue
			}
			recvMAC := protected[:c.hmacSize]
			protected = protected[c.hmacSize:]
			mac := hmac.New(c.hashFactory, cand.hmacKey)
			mac.Write(protected)
			if !hmac.Equal(recvMAC, mac.Sum(nil)) {
				lastErr = E.New("invalid tls data packet hmac")
				continue
			}
		}
		plain := protected
		if cand.block != nil {
			bs := cand.block.BlockSize()
			if len(protected) < bs*2 || len(protected)%bs != 0 {
				lastErr = E.New("invalid tls data packet")
				continue
			}
			iv := protected[:bs]
			ct := protected[bs:]
			dec := make([]byte, len(ct))
			cipher.NewCBCDecrypter(cand.block, iv).CryptBlocks(dec, ct)
			unpadded, err := pkcs7Unpad(dec, bs)
			if err != nil {
				lastErr = err
				continue
			}
			plain = unpadded
		}
		if c.isStatic {
			if len(plain) < 8 {
				lastErr = E.New("invalid static key payload")
				continue
			}
			pid := binary.BigEndian.Uint32(plain[:4])
			ts := binary.BigEndian.Uint32(plain[4:8])
			if pid == 0 {
				lastErr = E.New("invalid static key packet id")
				continue
			}
			if c.replayWindow != nil && !c.replayWindow.AcceptLongForm(pid, ts) {
				return 0, nil, E.New("replayed static key data packet")
			}
			return pid, append([]byte{}, plain[8:]...), nil
		}
		if len(plain) < 4 {
			lastErr = E.New("invalid tls data packet")
			continue
		}
		pid := binary.BigEndian.Uint32(plain[:4])
		if c.replayWindow != nil && !c.replayWindow.Accept(pid) {
			return 0, nil, E.New("replayed tls data packet")
		}
		return pid, append([]byte{}, plain[4:]...), nil
	}
	if lastErr == nil {
		lastErr = E.New("invalid tls data packet")
	}
	return 0, nil, lastErr
}

func (c *legacyCbcCodec) DecodeBuffer(aadPrefix []byte, payload []byte, headroom int) (uint32, *buf.Buffer, error) {
	pid, dec, err := c.Decode(aadPrefix, payload)
	if err != nil {
		return 0, nil, err
	}
	return pid, newDataPacketBuffer(headroom, dec), nil
}

type tlsStreamCipherMode uint8

const (
	tlsStreamCipherModeCFB tlsStreamCipherMode = iota
	tlsStreamCipherModeOFB
)

func tlsStreamCipherSpec(cipherName string) (tlsStreamCipherMode, string, int, error) {
	var mode tlsStreamCipherMode
	var cbcCipherName string
	if strings.HasSuffix(cipherName, "-CFB") {
		mode = tlsStreamCipherModeCFB
		cbcCipherName = strings.TrimSuffix(cipherName, "-CFB") + "-CBC"
	} else if strings.HasSuffix(cipherName, "-OFB") {
		mode = tlsStreamCipherModeOFB
		cbcCipherName = strings.TrimSuffix(cipherName, "-OFB") + "-CBC"
	} else {
		return 0, "", 0, E.New("unsupported tls stream cipher")
	}
	cipherKeySize, err := staticCipherKeySize(cbcCipherName)
	if err != nil {
		return 0, "", 0, E.New("unsupported tls stream cipher")
	}
	return mode, cbcCipherName, cipherKeySize, nil
}

type legacyStreamCodec struct {
	sendBlock     cipher.Block
	sendHMACKey   []byte
	recvBlock     cipher.Block
	recvHMACKey   []byte
	hashFactory   func() hash.Hash
	hmacSize      int
	isOFB         bool
	sendTimestamp uint32
	replayWindow  *replayWindow
}

func newTLSStreamDataCodecFallback(keyMaterial []byte, server bool, cipherName, authName string, replayWindowSize uint32, replayWindowTime time.Duration) (dataCodec, error) {
	if len(keyMaterial) < 256 {
		return nil, E.New("invalid tls key material")
	}
	var isOFB bool
	var cbcName string
	if strings.HasSuffix(cipherName, "-CFB") {
		cbcName = strings.TrimSuffix(cipherName, "-CFB") + "-CBC"
	} else if strings.HasSuffix(cipherName, "-OFB") {
		isOFB = true
		cbcName = strings.TrimSuffix(cipherName, "-OFB") + "-CBC"
	} else {
		return nil, E.New("unsupported tls stream cipher")
	}
	keySize, err := staticCipherKeySize(cbcName)
	if err != nil {
		return nil, E.New("unsupported tls stream cipher")
	}
	keySlots := splitStaticKeyMaterial(keyMaterial)
	sendSlot, recvSlot := tlsDataKeySlots(keySlots, server)
	hashFactory, hmacSize, err := staticHMACFactory(authName)
	if err != nil {
		return nil, err
	}
	sendBlk, err := newStaticCipherBlock(cbcName, sendSlot.cipherKey, keySize)
	if err != nil {
		return nil, err
	}
	recvBlk, err := newStaticCipherBlock(cbcName, recvSlot.cipherKey, keySize)
	if err != nil {
		return nil, err
	}
	var sh, rh []byte
	if hmacSize > 0 {
		sh = append([]byte{}, sendSlot.hmacKey[:hmacSize]...)
		rh = append([]byte{}, recvSlot.hmacKey[:hmacSize]...)
	}
	return &legacyStreamCodec{
		sendBlock:     sendBlk,
		sendHMACKey:   sh,
		recvBlock:     recvBlk,
		recvHMACKey:   rh,
		hashFactory:   hashFactory,
		hmacSize:      hmacSize,
		isOFB:         isOFB,
		sendTimestamp: uint32(time.Now().Unix()),
		replayWindow:  newReplayWindow(replayWindowSize, replayWindowTime),
	}, nil
}

func (c *legacyStreamCodec) EncodedLength(payloadLength int) int {
	return c.hmacSize + c.sendBlock.BlockSize() + payloadLength
}

func (c *legacyStreamCodec) stream(blk cipher.Block, iv []byte, encrypt bool) cipher.Stream {
	if c.isOFB {
		return cipher.NewOFB(blk, iv) //nolint:staticcheck
	}
	if encrypt {
		return cipher.NewCFBEncrypter(blk, iv) //nolint:staticcheck
	}
	return cipher.NewCFBDecrypter(blk, iv) //nolint:staticcheck
}

func (c *legacyStreamCodec) Encode(packetID uint32, aadPrefix []byte, payload []byte) ([]byte, error) {
	_ = aadPrefix
	if packetID == 0 {
		return nil, E.New("invalid data packet id")
	}
	iv := make([]byte, c.sendBlock.BlockSize())
	binary.BigEndian.PutUint32(iv[:4], packetID)
	binary.BigEndian.PutUint32(iv[4:8], c.sendTimestamp)
	ct := make([]byte, len(payload))
	c.stream(c.sendBlock, iv, true).XORKeyStream(ct, payload)
	protected := append(iv, ct...)
	if c.hmacSize == 0 {
		return protected, nil
	}
	mac := hmac.New(c.hashFactory, c.sendHMACKey)
	mac.Write(protected)
	return append(mac.Sum(nil), protected...), nil
}

func (c *legacyStreamCodec) EncodeBuffer(packetID uint32, aadPrefix []byte, payload *buf.Buffer) (*buf.Buffer, error) {
	enc, err := c.Encode(packetID, aadPrefix, payload.Bytes())
	if err != nil {
		payload.Release()
		return nil, err
	}
	out := buf.NewSize(payload.Start() + len(enc))
	out.Resize(payload.Start(), 0)
	_, _ = out.Write(enc)
	payload.Release()
	return out, nil
}

func (c *legacyStreamCodec) Decode(aadPrefix []byte, payload []byte) (uint32, []byte, error) {
	_ = aadPrefix
	protected := payload
	if c.hmacSize > 0 {
		if len(protected) < c.hmacSize {
			return 0, nil, E.New("invalid tls stream data packet")
		}
		recvMAC := protected[:c.hmacSize]
		protected = protected[c.hmacSize:]
		mac := hmac.New(c.hashFactory, c.recvHMACKey)
		mac.Write(protected)
		if !hmac.Equal(recvMAC, mac.Sum(nil)) {
			return 0, nil, E.New("invalid tls stream data packet hmac")
		}
	}
	bs := c.recvBlock.BlockSize()
	if len(protected) <= bs {
		return 0, nil, E.New("invalid tls stream data packet")
	}
	iv := protected[:bs]
	pid := binary.BigEndian.Uint32(iv[:4])
	ts := binary.BigEndian.Uint32(iv[4:8])
	plain := make([]byte, len(protected)-bs)
	c.stream(c.recvBlock, iv, false).XORKeyStream(plain, protected[bs:])
	if c.replayWindow != nil && !c.replayWindow.AcceptLongForm(pid, ts) {
		return 0, nil, E.New("replayed tls stream data packet")
	}
	return pid, plain, nil
}

func (c *legacyStreamCodec) DecodeBuffer(aadPrefix []byte, payload []byte, headroom int) (uint32, *buf.Buffer, error) {
	pid, dec, err := c.Decode(aadPrefix, payload)
	if err != nil {
		return 0, nil, err
	}
	return pid, newDataPacketBuffer(headroom, dec), nil
}
