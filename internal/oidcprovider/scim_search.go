package oidcprovider

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/zhizhun-tech/memberid/internal/identity"
)

const (
	scimSearchSchema = "urn:ietf:params:scim:api:messages:2.0:SearchRequest"
	maxSCIMPage      = 100
	maxSCIMInput     = 16 << 10
)

type scimQuery struct {
	schema       string
	start, count int
	filter       *string
	projection   map[string]bool
	exclude      bool
}

func (q scimQuery) includes(path string) bool {
	if q.projection == nil {
		return true
	}
	return q.projection[strings.ToLower(path)] != q.exclude
}

func (q *scimQuery) project(paths []string, exclude bool) bool {
	if q.projection != nil || len(paths) == 0 || len(paths) > 32 {
		return false
	}
	q.projection = make(map[string]bool)
	q.exclude = exclude
	for _, path := range paths {
		name := strings.ToLower(strings.TrimSpace(path))
		name = strings.TrimPrefix(name, strings.ToLower(q.schema)+":")
		if name == "" || len(name) > 256 {
			return false
		}
		q.projection[name] = true
		if name == "meta" {
			q.projection["meta.location"], q.projection["meta.resourcetype"] = true, true
		}
	}
	return true
}

func parseSCIMQuery(r *http.Request, body []byte, schema string, collection bool) (scimQuery, *scimError) {
	q := scimQuery{schema: schema, start: 1, count: 50}
	invalid := &scimError{400, "invalidSyntax"}
	if r.Method == http.MethodPost {
		if r.URL.RawQuery != "" || !q.search(body) {
			return q, invalid
		}
	} else {
		values, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			return q, invalid
		}
		seen := make(map[string]bool)
		for key, vs := range values {
			name := strings.ToLower(key)
			if seen[name] || len(vs) != 1 || !utf8.ValidString(vs[0]) {
				return q, invalid
			}
			seen[name] = true
			switch name {
			case "attributes", "excludedattributes":
				if !q.project(strings.Split(vs[0], ","), name == "excludedattributes") {
					return q, invalid
				}
			case "filter":
				if !collection || vs[0] == "" {
					return q, &scimError{400, "invalidFilter"}
				}
				q.filter = &vs[0]
			case "count", "startindex":
				n, err := strconv.Atoi(vs[0])
				if !collection || err != nil {
					return q, invalid
				}
				if name == "count" {
					q.count = n
				} else {
					q.start = n
				}
			default:
				return q, invalid
			}
		}
	}
	q.start = max(1, q.start)
	q.count = min(maxSCIMPage, max(0, q.count))
	return q, nil
}

// Decode the flat SearchRequest exactly once. Attribute names are
// case-insensitive, so differently cased repetitions are duplicates too.
func (q *scimQuery) search(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool)
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return false
		}
		name := strings.ToLower(key.(string))
		var raw json.RawMessage
		if seen[name] || d.Decode(&raw) != nil || string(raw) == "null" {
			return false
		}
		seen[name] = true
		switch name {
		case "schemas":
			var schemas []string
			if json.Unmarshal(raw, &schemas) != nil || len(schemas) != 1 || schemas[0] != scimSearchSchema {
				return false
			}
		case "filter":
			if json.Unmarshal(raw, &q.filter) != nil {
				return false
			}
		case "startindex":
			if json.Unmarshal(raw, &q.start) != nil {
				return false
			}
		case "count":
			if json.Unmarshal(raw, &q.count) != nil {
				return false
			}
		case "attributes", "excludedattributes":
			var paths []string
			if json.Unmarshal(raw, &paths) != nil || !q.project(paths, name == "excludedattributes") {
				return false
			}
		default:
			return false
		}
	}
	if _, err := d.Token(); err != nil {
		return false
	}
	_, err := d.Token()
	return seen["schemas"] && err == io.EOF
}

// Read bounded bodies before opening a database snapshot. Interpret the
// input only after authorizing the corresponding lookup or collection.
func scimInput(w http.ResponseWriter, r *http.Request) ([]byte, *scimError) {
	if len(r.URL.RawQuery) > maxSCIMInput {
		return nil, &scimError{414, ""}
	}
	if r.Method != http.MethodPost {
		if r.ContentLength != 0 {
			return nil, &scimError{400, "invalidSyntax"}
		}
		return nil, nil
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || !strings.EqualFold(media, scimMediaType) || params["charset"] != "" && !strings.EqualFold(params["charset"], "utf-8") {
		return nil, &scimError{415, ""}
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSCIMInput))
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		return nil, &scimError{413, ""}
	}
	if err != nil {
		return nil, &scimError{400, "invalidSyntax"}
	}
	return data, nil
}

// Consume one quoted comparison at a time so an "or" inside a name or
// escaped string cannot introduce a second filter. Only Group IDs may be joined.
var (
	scimComparison = regexp.MustCompile(`(?i)^([^\s]+) +(eq|sw|co) +("(?:[^"\\]|\\.)*")`)
	scimOr         = regexp.MustCompile(`(?i)^ +or +`)
)

func (q scimQuery) comparison() (identity.SCIMFilter, *scimError) {
	var filter identity.SCIMFilter
	if q.filter == nil {
		return filter, nil
	}
	invalid := &scimError{400, "invalidFilter"}
	rest := strings.TrimSpace(*q.filter)
	seen := make(map[string]bool)
	for {
		parts := scimComparison.FindStringSubmatch(rest)
		var value string
		if len(parts) != 4 || json.Unmarshal([]byte(parts[3]), &value) != nil || strings.ContainsRune(value, 0) || utf8.RuneCountInString(value) > 256 {
			return filter, invalid
		}
		rest = rest[len(parts[0]):]
		attr := strings.TrimPrefix(strings.ToLower(parts[1]), strings.ToLower(q.schema)+":")
		op := strings.ToLower(parts[2])
		if attr == "displayname" && len(seen) == 0 && rest == "" {
			return identity.SCIMFilter{NameOp: op, Name: value}, nil
		}
		if op != "eq" || (attr != "id" && !(q.schema == scimUserSchema && attr == "username")) {
			return filter, invalid
		}
		if !seen[value] {
			seen[value] = true
			if len(seen) > 100 {
				return filter, invalid
			}
			filter.IDs = append(filter.IDs, value)
		}
		if rest == "" {
			return filter, nil
		}
		join := scimOr.FindString(rest)
		if q.schema != scimGroupSchema || join == "" {
			return filter, invalid
		}
		rest = rest[len(join):]
	}
}
