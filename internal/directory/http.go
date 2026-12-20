package directory

import (
	"errors"
	"net/http"
	"os"
	"time"
)

// Offline is set by the native development launcher for synthetic installations.
// Interactive sign-in switches alone do not control background and management I/O.
func Offline() bool {
	return os.Getenv("MEMBERID_LOCAL_DIRECTORY_OFFLINE") == "true"
}

func NewHTTPClient() *http.Client {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	if Offline() {
		client.Transport = offlineTransport{}
	}
	return client
}

type offlineTransport struct{}

func (offlineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("directory provider offline")
}
