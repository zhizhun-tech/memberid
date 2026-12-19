package console

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/zhizhun-tech/memberid/internal/config"
	"github.com/zhizhun-tech/memberid/internal/consolestate"
	"github.com/zhizhun-tech/memberid/internal/management"
	"github.com/zhizhun-tech/memberid/internal/pagefooter"
)

var pagePath = regexp.MustCompile(`^/(organizations(/[A-Za-z0-9_-]+(/((members|groups)(/[A-Za-z0-9_-]+)?|providers|oidc-applications|api-resources|saml-service-providers|events|authentication-events))?)?|members|groups|providers|oidc-applications|api-resources|saml-service-providers|events|authentication-events)?$`)

// Only page routes receive the application entry point. API, authentication,
// missing assets, and unknown paths retain their own HTTP responses.
func registerPages(routes management.RouteMux, static fs.FS, footer []config.FooterItem) {
	index, err := consoleIndex(static, footer)
	routes.Handle("GET /assets/", http.FileServer(http.FS(static)))
	routes.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "" || (r.URL.Path != "/auth/confirmation" && !pagePath.MatchString(r.URL.Path)) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "console assets unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(index)
		}
	})
}

func consoleIndex(static fs.FS, footer []config.FooterItem) ([]byte, error) {
	index, err := fs.ReadFile(static, "index.html")
	if err != nil || len(footer) == 0 {
		return index, err
	}
	head, rest, ok := bytes.Cut(index, []byte("</head>"))
	if !ok {
		return nil, errors.New("missing console document head")
	}
	// Marshal escapes HTML delimiters, including a closing script tag in a label.
	items, err := json.Marshal(footer)
	if err != nil {
		return nil, err
	}
	return bytes.Join([][]byte{
		head, []byte(`<script type="application/json" id="site-footer">`),
		items, []byte("</script></head>"), rest,
	}, nil), nil
}

// A return target is a local, canonical console page, never an arbitrary URL
// or a protocol/API endpoint. It is stored with the single-use login state.
func validReturnTo(value string) bool {
	if len(value) > 4096 || strings.ContainsAny(value, "\\#\r\n\t") || !strings.HasPrefix(value, "/") || strings.HasPrefix(value, "//") {
		return false
	}
	u, err := url.Parse(value)
	if err != nil || u.IsAbs() || u.Host != "" || u.User != nil || u.RawPath != "" || !pagePath.MatchString(u.Path) {
		return false
	}
	_, err = url.ParseQuery(u.RawQuery)
	return err == nil
}

func loginFailure(w http.ResponseWriter, r *http.Request, returnTo, code string) {
	u, _ := url.Parse(returnTo)
	query := u.Query()
	query.Set("error", code)
	u.RawQuery = query.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

//go:embed login_recovery.html
var pageFiles embed.FS

var loginRecoveryPage = pagefooter.Parse(pageFiles, "login_recovery.html")

func (s *Service) loginRecovery(w http.ResponseWriter, err error, returnTo string) {
	status, reason, message := http.StatusBadRequest, "invalid", "本次登录已失效"
	switch {
	case errors.Is(err, consolestate.ErrExpiredLogin):
		reason, message = "expired", "本次登录已超时"
	case errors.Is(err, consolestate.ErrInvalidLogin):
		returnTo = "/"
	default:
		status, reason, message = http.StatusServiceUnavailable, "unavailable", "登录服务暂时不可用"
	}
	// Log only a fixed category. Callback URLs and storage errors can contain secrets.
	slog.Warn("Console login callback rejected", "reason", reason)
	if !validReturnTo(returnTo) {
		returnTo = "/"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = loginRecoveryPage.Execute(w, struct {
		Message, Retry string
		Footer         []config.FooterItem
	}{
		message, "/auth/login?returnTo=" + url.QueryEscape(returnTo), s.footer,
	})
}
