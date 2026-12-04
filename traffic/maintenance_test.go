package traffic

import (
	"context"
	"sync"
	"testing"
)

func TestCompactIndexSerializesWithConcurrentRecord(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			tr.record(newFlow("compact.example", "GET", "/item", nil, []byte(`{"ok":true}`)))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 3; i++ {
			if _, err := tr.CompactIndex(context.Background(), false); err != nil {
				t.Errorf("CompactIndex(full=false) failed: %v", err)
				return
			}
		}
	}()
	wg.Wait()

	if _, err := tr.CompactIndex(context.Background(), true); err != nil {
		t.Fatalf("CompactIndex(full=true) failed: %v", err)
	}
}
