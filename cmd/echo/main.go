package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"time"
)

type reply struct {
	Upstream      string `json:"upstream"`
	Method        string `json:"method"`
	URI           string `json:"uri"`
	Host          string `json:"host"`
	ForwardedFor  string `json:"x_forwarded_for"`
	RealIP        string `json:"x_real_ip"`
	ForwardedHost string `json:"x_forwarded_host"`
	RequestID     string `json:"x_request_id"`
	BodyBytes     int    `json:"body_bytes"`
}

func main() {
	addr := flag.String("addr", ":3000", "listen address")
	name := flag.String("name", "echo", "name returned in every response")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 10<<20))
		w.Header().Set("Server", "demo-echo/1.0")
		w.Header().Set("X-Powered-By", "PHP/8.3.0")
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(reply{
			Upstream:      *name,
			Method:        r.Method,
			URI:           r.RequestURI,
			Host:          r.Host,
			ForwardedFor:  r.Header.Get("X-Forwarded-For"),
			RealIP:        r.Header.Get("X-Real-Ip"),
			ForwardedHost: r.Header.Get("X-Forwarded-Host"),
			RequestID:     r.Header.Get("X-Request-Id"),
			BodyBytes:     int(n),
		})
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
	}
	log.Printf("echo upstream %q listening on %s", *name, *addr)
	log.Fatal(srv.ListenAndServe())
}
