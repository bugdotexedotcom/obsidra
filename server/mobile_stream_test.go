package server

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
)

func TestTranscodePNGToScaledJPEG(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 1080, 1920))
	for y := 0; y < 1920; y += 20 {
		for x := 0; x < 1080; x += 20 {
			img.Set(x, y, color.RGBA{R: 30, G: 120, B: 220, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	jpg, origW, origH, err := transcodePNGToScaledJPEG(buf.Bytes(), 540, 72)
	if err != nil {
		t.Fatalf("transcode failed: %v", err)
	}
	if origW != 1080 || origH != 1920 {
		t.Fatalf("orig dims = %dx%d, want 1080x1920", origW, origH)
	}
	dec, err := jpeg.Decode(bytes.NewReader(jpg))
	if err != nil {
		t.Fatalf("invalid output jpeg: %v", err)
	}
	if dec.Bounds().Dx() != 540 || dec.Bounds().Dy() != 960 {
		t.Fatalf("scaled dims = %dx%d, want 540x960", dec.Bounds().Dx(), dec.Bounds().Dy())
	}
}

func TestParseWMSizePrefersOverride(t *testing.T) {
	w, h := parseWMSize("Physical size: 1264x2780\nOverride size: 720x1600\n")
	if w != 720 || h != 1600 {
		t.Fatalf("got %dx%d, want 720x1600", w, h)
	}
	w2, h2 := parseWMSize("Physical size: 1080x1920\n")
	if w2 != 1080 || h2 != 1920 {
		t.Fatalf("got %dx%d, want 1080x1920", w2, h2)
	}
}

func TestBuildMobileInputArgsValidationAndEscaping(t *testing.T) {
	// Valid tap
	args, err := buildMobileInputArgs("localhost:53369", mobileInputRequest{Action: "tap", X: 540, Y: 1215})
	if err != nil || strings.Join(args, " ") != "-s localhost:53369 shell input tap 540 1215" {
		t.Fatalf("tap args=%v err=%v", args, err)
	}
	// Out-of-bounds tap rejected
	if _, err := buildMobileInputArgs("localhost:53369", mobileInputRequest{Action: "tap", X: -1, Y: 10}); err == nil {
		t.Fatal("expected negative tap coordinate to fail")
	}
	// Swipe duration clamped & valid
	args, err = buildMobileInputArgs("localhost:53369", mobileInputRequest{Action: "swipe", X: 100, Y: 800, X2: 100, Y2: 200})
	if err != nil || args[len(args)-1] != "250" {
		t.Fatalf("swipe args=%v err=%v", args, err)
	}
	// Keycode allowlist
	args, err = buildMobileInputArgs("localhost:53369", mobileInputRequest{Action: "key", Keycode: "back"})
	if err != nil || args[len(args)-1] != "4" {
		t.Fatalf("key args=%v err=%v", args, err)
	}
	if _, err := buildMobileInputArgs("localhost:53369", mobileInputRequest{Action: "key", Keycode: "4;id"}); err == nil {
		t.Fatal("expected injected keycode to fail")
	}
	// Text escaping (spaces -> %s, shell metachars escaped, control chars rejected)
	args, err = buildMobileInputArgs("localhost:53369", mobileInputRequest{Action: "text", Text: "a b;c$d"})
	if err != nil || args[len(args)-1] != `a%sb\;c\$d` {
		t.Fatalf("escaped text=%v err=%v", args, err)
	}
	if _, err := buildMobileInputArgs("localhost:53369", mobileInputRequest{Action: "text", Text: "hi\nid"}); err == nil {
		t.Fatal("expected newline in text to be rejected")
	}
}

func TestMobileStreamHubRefCountStopsOnLastUnsubscribe(t *testing.T) {
	hub := &mobileStreamHub{streams: map[string]*mobileDeviceStream{}}
	_, ch1 := hub.subscribe("test-serial-1")
	_, ch2 := hub.subscribe("test-serial-1")
	if hub.activeCount() != 1 {
		t.Fatalf("activeCount = %d, want 1 shared broadcaster", hub.activeCount())
	}
	hub.unsubscribe("test-serial-1", ch1)
	if hub.activeCount() != 1 {
		t.Fatalf("activeCount after 1st unsub = %d, want 1", hub.activeCount())
	}
	hub.unsubscribe("test-serial-1", ch2)
	if hub.activeCount() != 0 {
		t.Fatalf("activeCount after last unsub = %d, want 0 (zero idle capture)", hub.activeCount())
	}
}

func TestDecodeBase64PNGOutputHandlesCRLFWrapping(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 16, 16))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	// Simulate CRLF-corrupted raw exec-out (0x0a -> 0x0d 0x0a): normalizeScreencapPNG must restore bit-exact PNG
	corrupted := bytes.ReplaceAll(buf.Bytes(), []byte("\n"), []byte("\r\n"))
	if isValidPNGBytes(corrupted) {
		t.Fatal("CRLF-corrupted PNG must fail isValidPNGBytes")
	}
	repaired, ok := normalizeScreencapPNG(corrupted)
	if !ok || !bytes.Equal(repaired, buf.Bytes()) {
		t.Fatal("normalizeScreencapPNG must losslessly invert PTY LF->CRLF translation")
	}
	// Base64 output with Android CRLF line wrapping must decode cleanly to bit-exact PNG
	var b64 bytes.Buffer
	rawB64 := []byte(strings.ReplaceAll(string(base64EncodeForTest(buf.Bytes())), "\n", "\r\n"))
	b64.Write(rawB64)
	got, err := decodeBase64PNGOutput(b64.Bytes())
	if err != nil {
		t.Fatalf("decodeBase64PNGOutput failed: %v", err)
	}
	if !bytes.Equal(got, buf.Bytes()) {
		t.Fatal("decoded PNG bytes do not match original")
	}
}

func base64EncodeForTest(b []byte) string {
	const enc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	_ = enc
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		v := uint32(b[i]) << 16
		pad := 0
		if i+1 < len(b) {
			v |= uint32(b[i+1]) << 8
		} else {
			pad++
		}
		if i+2 < len(b) {
			v |= uint32(b[i+2])
		} else {
			pad++
		}
		out.WriteByte(enc[(v>>18)&0x3f])
		out.WriteByte(enc[(v>>12)&0x3f])
		if pad >= 2 {
			out.WriteByte('=')
		} else {
			out.WriteByte(enc[(v>>6)&0x3f])
		}
		if pad >= 1 {
			out.WriteByte('=')
		} else {
			out.WriteByte(enc[v&0x3f])
		}
		if ((i/3)+1)%19 == 0 {
			out.WriteByte('\n')
		}
	}
	return out.String()
}
