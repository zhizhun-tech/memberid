// Package contracttest checks registrations made by real net/http routers.
package contracttest

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/zhizhun-tech/memberid/internal/contracts"
)

// Mux records explicit patterns, excluding net/http's implicit HEAD matching.
// Register business routes here before mounting documentation or static files.
type Mux struct {
	http.ServeMux
	patterns []string
}

func (m *Mux) Handle(pattern string, handler http.Handler) {
	m.ServeMux.Handle(pattern, handler)
	m.patterns = append(m.patterns, pattern)
}

func (m *Mux) HandleFunc(pattern string, handler func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(handler))
}

func (m *Mux) Check(ctx context.Context, s contracts.Surface) error {
	data, err := s.Document()
	if err != nil {
		return err
	}
	doc, err := openapi3.NewLoader().LoadFromData(data)
	if err != nil {
		return err
	}
	if doc.OpenAPI != "3.1.2" {
		return fmt.Errorf("%s: expected OpenAPI 3.1.2", s)
	}
	if err := doc.Validate(ctx); err != nil {
		return err
	}
	want := map[string]bool{}
	for path, item := range doc.Paths.Map() {
		auth := s == contracts.BFF && (path == "/auth/login" || path == "/auth/callback" || path == "/auth/backchannel-logout")
		if !auth && !strings.HasPrefix(path, s.Prefix()+"/") {
			return fmt.Errorf("%s: unexpected path %s", s, path)
		}
		for method, op := range item.Operations() {
			if op.OperationID == "" {
				return fmt.Errorf("missing operationId on %s %s", method, path)
			}
			want[method+" "+path] = true
		}
	}
	for _, pattern := range m.patterns {
		if !want[pattern] {
			return fmt.Errorf("%s: undocumented route %s", s, pattern)
		}
		delete(want, pattern)
	}
	for pattern := range want {
		return fmt.Errorf("%s: missing route %s", s, pattern)
	}
	return nil
}
