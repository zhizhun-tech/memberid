package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"unicode"
)

type Footer struct {
	Items []FooterItem `json:"items"`
}

// FooterItem contains only public display data. An omitted URL means plain text.
type FooterItem struct {
	Text string  `json:"text"`
	URL  *string `json:"url,omitempty"`
}

func (footer Footer) Validate() error {
	for i, item := range footer.Items {
		if strings.TrimSpace(item.Text) == "" {
			return fmt.Errorf("footer.items[%d].text must not be blank", i)
		}
		if item.URL != nil && !validFooterURL(*item.URL) {
			return fmt.Errorf("footer.items[%d].url must be an absolute HTTPS URL without credentials", i)
		}
	}
	return nil
}

func validFooterURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "*") ||
		strings.ContainsAny(raw, "\\<>\"") || strings.ContainsFunc(raw, unicode.IsSpace) {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if err != nil || port == 0 {
			return false
		}
	}
	// url.Parse checks escapes in the path and fragment but leaves the query raw.
	_, err = url.QueryUnescape(u.RawQuery)
	return err == nil
}
