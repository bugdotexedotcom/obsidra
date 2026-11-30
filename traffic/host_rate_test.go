package traffic

import (
	"testing"
	"time"
)

func TestHostPacerDisabledIsNoop(t *testing.T) {
	tr := &Traffic{}
	start := time.Now()
	tr.waitHost("example.com")
	if elapsed := time.Since(start); elapsed > 20*time.Millisecond {
		t.Fatalf("disabled pacer blocked for %s", elapsed)
	}
}

func TestHostPacerTokensAndCooldown(t *testing.T) {
	tr := &Traffic{hostRate: map[string]*hostRateState{}, hostRPS: 50, hostBurst: 1}
	tr.waitHost("example.com")
	start := time.Now()
	tr.waitHost("example.com")
	if elapsed := time.Since(start); elapsed < 10*time.Millisecond {
		t.Fatalf("second request was not paced (%s)", elapsed)
	}
	tr.penalizeHost("example.com")
	start = time.Now()
	tr.waitHost("example.com")
	if elapsed := time.Since(start); elapsed < 400*time.Millisecond {
		t.Fatalf("cooldown not applied (%s)", elapsed)
	}
}
