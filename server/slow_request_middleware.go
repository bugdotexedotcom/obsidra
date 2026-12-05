package server

import (
	"log"
	"net/http"
	"time"
)

// slowRequestThreshold is the latency above which a request is logged with its
// duration. Console reads are expected to answer in milliseconds; anything past
// this is either a starved resource or a query that needs an index, and the log
// line names which path and how long instead of leaving it to guesswork.
const slowRequestThreshold = 1500 * time.Millisecond

// slowRequestMiddleware records the wall-clock duration of every request and logs
// the ones over the threshold. It is deliberately allocation-light: a wrapper
// struct plus one time.Now on each side, so it cannot become the bottleneck it
// exists to detect.
func slowRequestMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if d := time.Since(start); d >= slowRequestThreshold {
			log.Printf("[slow-http] %s %s took %s", r.Method, r.URL.Path, d.Round(time.Millisecond))
		}
	})
}
