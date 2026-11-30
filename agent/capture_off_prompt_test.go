package agent

import (
	"strings"
	"testing"
)

// Capture is the evidence plane: when the recording CA is absent the worker prompt
// must say so, otherwise agents report HTTP proof the host can never verify.
func TestWorkerPromptCaptureOffWarning(t *testing.T) {
	off := workerSystem("http://host.docker.internal:18080", "", "/tmp/data", "/tmp/run")
	if !strings.Contains(off, "Evidence capture is OFF") {
		t.Fatal("capture-off worker prompt is missing the evidence warning")
	}
	on := workerSystem("http://127.0.0.1:8788", "/tmp/data/traffic/_ca/mitmproxy-ca-cert.pem", "/tmp/data", "/tmp/run")
	if strings.Contains(on, "Evidence capture is OFF") {
		t.Fatal("capture-on worker prompt must not carry the capture-off warning")
	}
}
