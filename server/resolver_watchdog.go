package server

import (
	"log"
	"os"
	"strings"
	"time"
)

// resolverWatchdog keeps the container's Docker-embedded DNS resolver in place.
//
// Agent bash commands run inside this container as root. A recon task started a local
// DNS sink and rewrote /etc/resolv.conf to point at it; from that moment "postgres" no
// longer resolved, so every database path (including login and the accounts page)
// answered 503 until the file was restored by hand. The container's resolver is not
// agent state: restoring it is safe, and it is restored only when the file we booted
// with carried the Docker marker, so host/k8s resolvers are never touched.
const (
	resolverConfigPath   = "/etc/resolv.conf"
	dockerResolverMarker = "127.0.0.11"
	resolverWatchPeriod  = 10 * time.Second
)

// StartResolverWatchdog runs until the server context is cancelled.
func (s *Server) StartResolverWatchdog() {
	expected, err := os.ReadFile(resolverConfigPath)
	if err != nil || !strings.Contains(string(expected), dockerResolverMarker) {
		return // not a Docker-managed resolver: leave it alone
	}
	go func() {
		t := time.NewTicker(resolverWatchPeriod)
		defer t.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-t.C:
			}
			restored, err := restoreTamperedResolver(resolverConfigPath, expected)
			switch {
			case err != nil:
				log.Printf("[resolver] /etc/resolv.conf was changed and could not be restored: %v", err)
			case restored:
				log.Printf("[resolver] /etc/resolv.conf was changed (Docker DNS removed); restored it — a task process running inside the container rewrote the resolver")
			}
		}
	}()
}

// restoreTamperedResolver rewrites path when it no longer carries the expected Docker
// resolver. Split out so the guard is testable without touching the real file.
func restoreTamperedResolver(path string, expected []byte) (bool, error) {
	current, err := os.ReadFile(path)
	if err == nil && strings.Contains(string(current), dockerResolverMarker) {
		return false, nil
	}
	if werr := os.WriteFile(path, expected, 0o644); werr != nil {
		return false, werr
	}
	return true, nil
}
