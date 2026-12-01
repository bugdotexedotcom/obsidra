package traffic

import "testing"

func TestCountIsCached(t *testing.T) {
	tr, _ := openTraffic(t)
	tr.record(newFlow("api.example.com", "GET", "/one", nil, []byte(`{}`)))
	tr.record(newFlow("api.example.com", "GET", "/two", nil, []byte(`{}`)))
	if n, err := tr.Count(); err != nil || n != 2 {
		t.Fatalf("initial Count=%d err=%v, want 2", n, err)
	}
	if err := tr.DB().Close(); err != nil {
		t.Fatal(err)
	}
	// Within the TTL the cached value must be returned without touching the closed DB.
	if n, err := tr.Count(); err != nil || n != 2 {
		t.Fatalf("cached Count=%d err=%v, want 2 after DB close", n, err)
	}
}
