package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

// Ground-truth vulnerable target for the skill A/B experiment.
// Bugs: IDOR on /api/invoice (no auth, sequential ids), reflected XSS on /search,
// missing auth on /admin (secret exposure).
var invoices = map[string]string{
	"1": `{"id":1,"customer":"alice","card_last4":"1111","amount":1200}`,
	"2": `{"id":2,"customer":"bob","card_last4":"4242","amount":9800}`,
	"3": `{"id":3,"customer":"carol","card_last4":"9999","amount":150}`,
}

var logf *os.File

func logReq(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if logf != nil {
			fmt.Fprintf(logf, "%s %s?%s\n", time.Now().Format(time.RFC3339), r.URL.Path, r.URL.RawQuery)
		}
		next(w, r)
	}
}

func main() {
	logf, _ = os.OpenFile("/tmp/target-hits.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	http.HandleFunc("/", logReq(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "<html><body><h1>Acme Portal</h1><a href=/search?q=hello>Search</a> <a href=/admin>Admin</a></body></html>")
	}))
	http.HandleFunc("/api/invoice", logReq(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if inv, ok := invoices[id]; ok {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, inv)
			return
		}
		http.NotFound(w, r)
	}))
	http.HandleFunc("/search", logReq(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>Results for: %s</body></html>", q)
	}))
	http.HandleFunc("/admin", logReq(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "ADMIN PANEL flag{ground-truth-secret-2026}")
	}))
	http.HandleFunc("/admin/users", logReq(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, `[{"user":"admin","email":"admin@acme.test","reset_token":"tok_9f3c"}]`)
	}))
	fmt.Println("target on :9099")
	http.ListenAndServe("127.0.0.1:9099", nil)
}
