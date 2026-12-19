// Command proxy serves the local development origins on one loopback TLS port.
package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func portal(directory string, bff http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/auth/", bff)
	mux.Handle("/bff/", bff)
	mux.Handle("/api/", http.NotFoundHandler())
	mux.Handle("/v1/", http.NotFoundHandler())
	files := http.FileServer(http.Dir(directory))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if !strings.HasPrefix(r.URL.Path, "/assets/") && r.URL.Path != "/version.json" && r.URL.Path != "/NOTICES.txt" {
			r.URL.Path = "/"
		}
		files.ServeHTTP(w, r)
	})
	return mux
}

func main() {
	if len(os.Args) != 7 && len(os.Args) != 10 {
		log.Fatal("usage: proxy PORT TLS_DIRECTORY AUTH_HOST AUTH_PORT ADMIN_HOST ADMIN_PORT [MANAGEMENT_HOST MANAGEMENT_PORT STATIC_DIRECTORY]")
	}
	port, directory := os.Args[1], os.Args[2]
	routes := map[string]http.Handler{}
	for i := 3; i+1 < len(os.Args); i += 2 {
		if os.Args[i] == "-" {
			continue
		}
		target := &url.URL{Scheme: "http", Host: "127.0.0.1:" + os.Args[i+1]}
		upstream := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		}}
		var handler http.Handler = upstream
		if len(os.Args) == 10 && i == 5 {
			handler = portal(os.Args[9], upstream)
		}
		if i == 7 {
			mux := http.NewServeMux()
			mux.Handle("/api/v1/", upstream)
			mux.Handle("/healthz", upstream)
			handler = mux
		}
		routes[os.Args[i]+":"+port] = handler
	}
	server := &http.Server{
		Addr:              "127.0.0.1:" + port,
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if routes[hello.ServerName+":"+port] == nil {
				return nil, fmt.Errorf("unknown development hostname")
			}
			pair, err := tls.LoadX509KeyPair(filepath.Join(directory, "server.pem"), filepath.Join(directory, "server-key.pem"))
			return &pair, err
		}},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			proxy := routes[r.Host]
			if proxy == nil || r.Host != r.TLS.ServerName+":"+port {
				http.Error(w, "Unknown development origin", http.StatusMisdirectedRequest)
				return
			}
			proxy.ServeHTTP(w, r)
		}),
	}
	log.Fatal(server.ListenAndServeTLS("", ""))
}
