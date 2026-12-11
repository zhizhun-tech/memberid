// Command proxy serves the two local development origins on one loopback TLS port.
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
	"time"
)

func main() {
	if len(os.Args) != 7 {
		log.Fatal("usage: proxy PORT TLS_DIRECTORY AUTH_HOST AUTH_PORT ADMIN_HOST ADMIN_PORT")
	}
	port, directory := os.Args[1], os.Args[2]
	routes := map[string]*httputil.ReverseProxy{}
	for _, i := range []int{3, 5} {
		target := &url.URL{Scheme: "http", Host: "127.0.0.1:" + os.Args[i+1]}
		routes[os.Args[i]+":"+port] = &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		}}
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
