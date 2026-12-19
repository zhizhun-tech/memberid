// Package contracts contains the independent target wire documents and their
// local documentation. Each listener opts in under its own access policy.
package contracts

import (
	"embed"
	"fmt"
	"net/http"
)

//go:embed *.json swagger
var files embed.FS

type Surface string

const (
	Management Surface = "management"
	SCIM       Surface = "scim"
	BFF        Surface = "bff"
)

func (s Surface) Prefix() string {
	return map[Surface]string{Management: "/api/v1", SCIM: "/scim/v2", BFF: "/bff/v1"}[s]
}

func (s Surface) Document() ([]byte, error) {
	if s.Prefix() == "" {
		return nil, fmt.Errorf("unknown API surface %q", s)
	}
	return files.ReadFile(string(s) + ".json")
}

// RegisterDocs mounts only the selected surface's document and the reviewed
// assets. Fail before registering anything if built without the local bundle.
func (s Surface) RegisterDocs(mux *http.ServeMux, protect func(http.Handler) http.Handler) error {
	if protect == nil {
		return fmt.Errorf("missing documentation access policy for %s", s)
	}
	document, err := s.Document()
	if err != nil {
		return err
	}
	root := s.Prefix() + "/docs/"
	docs := http.NewServeMux()
	add := func(path, mediaType string, data []byte) {
		docs.HandleFunc("GET "+root+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", mediaType)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
			w.Write(data)
		})
	}
	add("openapi.json", "application/json", document)
	for _, item := range []struct{ path, file, mediaType string }{
		{"{$}", "index.html", "text/html; charset=utf-8"},
		{"init.js", "init.js", "text/javascript"},
		{"swagger-ui.css", "dist/swagger-ui.css", "text/css"},
		{"swagger-ui-bundle.js", "dist/swagger-ui-bundle.js", "text/javascript"},
		{"NOTICES.txt", "dist/NOTICES.txt", "text/plain; charset=utf-8"},
	} {
		data, err := files.ReadFile("swagger/" + item.file)
		if err != nil {
			return fmt.Errorf("build local Swagger UI assets: %w", err)
		}
		add(item.path, item.mediaType, data)
	}
	mux.Handle(root, protect(docs))
	return nil
}
