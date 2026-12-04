package server

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestComputeH264StreamSizeMultipleOf16(t *testing.T) {
	w, h := computeH264StreamSize(1264, 2780, 544)
	if w != 544 || h%16 != 0 || h < 1100 || h > 1250 {
		t.Fatalf("got %dx%d, want 544x(~1184 multiple of 16)", w, h)
	}
	w2, h2 := computeH264StreamSize(0, 0, 544)
	if w2%16 != 0 || h2%16 != 0 {
		t.Fatalf("fallback dims not multiple of 16: %dx%d", w2, h2)
	}
}

func TestAnnexBParserSplitsChunkedNALs(t *testing.T) {
	sps := []byte{0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1f}
	pps := []byte{0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80}
	idr := []byte{0, 0, 0, 1, 0x65, 0xb8, 0x00, 0x04, 0xaa}
	full := append(append(append([]byte(nil), sps...), pps...), idr...)

	var got [][]byte
	p := &annexBParser{onNAL: func(n []byte) { got = append(got, n) }}
	// Feed 3 bytes at a time to stress split start-code boundaries
	for i := 0; i < len(full); i += 3 {
		end := min(len(full), i+3)
		p.write(full[i:end])
	}
	p.flush()
	if len(got) != 3 {
		t.Fatalf("parsed %d NALs, want 3", len(got))
	}
	if !bytes.Equal(got[0], sps) || !bytes.Equal(got[1], pps) || !bytes.Equal(got[2], idr) {
		t.Fatalf("NAL mismatch: got=%x", got)
	}
}

func TestAnnexBParserCapsMalformedBufferAndRecovers(t *testing.T) {
	var got [][]byte
	p := &annexBParser{onNAL: func(n []byte) { got = append(got, n) }}
	// Start code followed by 6 MiB of non-Annex-B garbage (no closing start code).
	p.write([]byte{0, 0, 0, 1, 0x65})
	chunk := bytes.Repeat([]byte{0xAA}, 512*1024)
	for i := 0; i < 12; i++ {
		p.write(chunk)
		if len(p.buf) > maxAnnexBBufferBytes {
			t.Fatalf("annexBParser.buf grew to %d bytes, exceeding cap %d", len(p.buf), maxAnnexBBufferBytes)
		}
	}
	// Subsequent valid NAL must still be parsed cleanly.
	sps := []byte{0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1f}
	pps := []byte{0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80}
	p.write(append(append([]byte(nil), sps...), pps...))
	p.flush()
	if len(got) != 2 || !bytes.Equal(got[0], sps) || !bytes.Equal(got[1], pps) {
		t.Fatalf("parser did not recover after oversized malformed data: got %d NALs", len(got))
	}
}

func TestH264HandleNALProducesConfigAndSelfContainedIDR(t *testing.T) {
	st := &mobileH264Stream{subs: map[chan h264Packet]struct{}{}}
	ch := make(chan h264Packet, 8)
	st.subs[ch] = struct{}{}

	sps := []byte{0, 0, 0, 1, 0x67, 0x42, 0xc0, 0x1f}
	pps := []byte{0, 0, 0, 1, 0x68, 0xce, 0x3c, 0x80}
	idr := []byte{0, 0, 0, 1, 0x65, 0xb8, 0x00, 0x04}
	pfr := []byte{0, 0, 0, 1, 0x41, 0x9a, 0x01, 0x02}

	st.handleNAL(sps)
	st.handleNAL(pps)
	st.handleNAL(idr)
	st.handleNAL(pfr)

	if len(ch) != 3 {
		t.Fatalf("expected 3 packets (config, keyframe, delta), got %d", len(ch))
	}
	cfg := <-ch
	kf := <-ch
	delta := <-ch
	if cfg.Flags != 0x02 || !bytes.Equal(cfg.Payload, append(append([]byte(nil), sps...), pps...)) {
		t.Fatalf("unexpected config packet: flags=%x len=%d", cfg.Flags, len(cfg.Payload))
	}
	if kf.Flags != 0x01 || !bytes.Contains(kf.Payload, sps) || !bytes.Contains(kf.Payload, idr) {
		t.Fatalf("keyframe must be self-contained with SPS+PPS+IDR: flags=%x", kf.Flags)
	}
	if delta.Flags != 0x00 || !bytes.Equal(delta.Payload, pfr) {
		t.Fatalf("unexpected delta packet: flags=%x", delta.Flags)
	}
	enc := encodeH264FramePacket(kf)
	if enc[0] != 0x01 || int(binary.BigEndian.Uint32(enc[1:5])) != len(kf.Payload) {
		t.Fatalf("bad wire frame header: %x", enc[:5])
	}
}

func TestMobileH264HubRefCountZeroIdle(t *testing.T) {
	hub := &mobileH264Hub{streams: map[string]*mobileH264Stream{}}
	_, ch1 := hub.subscribe("h264-test-1")
	_, ch2 := hub.subscribe("h264-test-1")
	if hub.activeCount() != 1 {
		t.Fatalf("activeCount=%d, want 1", hub.activeCount())
	}
	hub.unsubscribe("h264-test-1", ch1)
	if hub.activeCount() != 1 {
		t.Fatalf("activeCount after 1st unsub=%d, want 1", hub.activeCount())
	}
	hub.unsubscribe("h264-test-1", ch2)
	if hub.activeCount() != 0 {
		t.Fatalf("activeCount after last unsub=%d, want 0", hub.activeCount())
	}
}
