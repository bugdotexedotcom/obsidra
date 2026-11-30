package server

// Temporary live smoke test: not committed. Run with the provider keys in env.
import (
	"context"
	"os"
	"testing"
	"time"
)

func TestLiveServiceIntelSmoke(t *testing.T) {
	if os.Getenv("SERVICE_INTEL_LIVE") != "1" {
		t.Skip("live smoke disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s := &Server{}
	cases := []struct {
		name   string
		fn     func(context.Context, string, int, []string) (serviceIntelOut, error)
		target string
		envKey string
	}{
		{"shodan", s.serviceIntelShodan, "1.1.1.1", "SHODAN_DEV"},
		{"virustotal", s.serviceIntelVirusTotal, "example.com", "VIRUSTOTAL_1"},
		{"securitytrails", s.serviceIntelSecurityTrails, "example.com", "SECURITYTRAILS"},
		{"urlscan", s.serviceIntelURLScan, "domain:example.com", "URLSCAN"},
		{"leakix", s.serviceIntelLeakIX, "1.1.1.1", "LEAKIX"},
		{"netlas", s.serviceIntelNetlas, "domain:example.com", "NETLAS"},
		{"fofa", s.serviceIntelFOFA, "domain=\"example.com\"", "FOFA_CRED"},
	}
	for _, c := range cases {
		key := os.Getenv(c.envKey)
		if key == "" {
			t.Logf("%s: key env %s empty, skipped", c.name, c.envKey)
			continue
		}
		out, err := c.fn(ctx, c.target, 5, []string{key})
		if err != nil {
			t.Logf("%s: error=%v", c.name, err)
			continue
		}
		t.Logf("%s: count=%d notes=%v", c.name, out.Count, out.Notes)
	}
}
