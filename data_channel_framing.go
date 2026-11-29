package openvpn

import (
	"math/rand/v2"
	"sync"
	"time"
)

type dataChannelFraming struct {
	compression                compressionSettings
	compressOutbound           bool
	fragmentSize               int
	lzoAdaptiveDisabled        bool
	lzoAdaptiveNext            time.Time
	lzoAdaptiveTotalBytes      int
	lzoAdaptiveCompressedBytes int

	access                   sync.Mutex
	fragCore                 *rsFragmentHandle //H
	framingCore              *rsFramingHandle  //H
	outgoingSequence         int
	incomingBySequence       map[int]*incomingFragmentBuffer
	incomingBytes            int
	incomingSequence         int
	incomingSequenceSet      bool
	reassemblyTimeout        time.Duration
	reassemblyMaxBytes       int
	reassemblyMaxPacketBytes int
}

func newDataChannelFraming(compression compressionSettings, fragment uint32, allowCompression allowCompressionPolicy) *dataChannelFraming {
	fragmentSize := int(fragment)
	if !compression.framingEnabled() && fragmentSize <= 0 {
		return nil
	}
	return &dataChannelFraming{
		compression:              compression,
		compressOutbound:         compression.compressesOutbound(allowCompression),
		fragmentSize:             fragmentSize,
		outgoingSequence:         int(rand.Uint32() & openVPNFragmentSequenceMask),
		incomingBySequence:       make(map[int]*incomingFragmentBuffer),
		reassemblyTimeout:        openVPNFragmentReassemblyTimeout,
		reassemblyMaxBytes:       openVPNFragmentReassemblyMaxBytes,
		reassemblyMaxPacketBytes: openVPNFragmentReassemblyMaxPacketBytes,
	}
}

func (f *dataChannelFraming) payloadOverhead() int {
	if f == nil {
		return 0
	}
	overhead := f.compression.framingOverhead()
	if f.fragmentSize > 0 {
		overhead += 4
	}
	return overhead
}

func (f *dataChannelFraming) Encode(payload []byte, fragmentSize int) ([][]byte, error) {
	if f == nil {
		return [][]byte{append([]byte{}, payload...)}, nil
	}
	return f.rsEncode(payload, fragmentSize) //H
}

func (f *dataChannelFraming) Decode(payload []byte) ([]byte, bool, error) {
	if f == nil {
		return append([]byte{}, payload...), true, nil
	}
	return f.rsDecode(payload) //H
}
