package resource

import (
	URL "net/url"
	"regexp"
	"strings"
)

// urlOrigin is the scheme and host of an address. Subscription tokens live in
// the user info, the query and as often in the path, so a log gets no more.
func urlOrigin(raw string) string {
	u, err := URL.Parse(raw)
	if err != nil || u.Host == "" {
		return "<invalid url>"
	}
	return strings.ToLower(u.Scheme + "://" + u.Host)
}

var urlInText = regexp.MustCompile(`(?i)https?://[^\s"']+`)

// redactedError is an error whose text has every address cut to its origin.
type redactedError struct {
	text string
	err  error
}

func (e *redactedError) Error() string { return e.text }
func (e *redactedError) Unwrap() error { return e.err }

// redactURLs keeps the secrets of a download address out of the text of err,
// which ends up in the log, in API answers and in provider.update events. A
// failed request quotes its whole address.
func redactURLs(err error) error {
	if err == nil {
		return nil
	}
	text := err.Error()
	redacted := urlInText.ReplaceAllStringFunc(text, func(raw string) string {
		tail := strings.TrimLeft(raw[strings.Index(raw, "://")+3:], "/")
		if !strings.ContainsAny(tail, "/?#@") {
			return raw // nothing but the host
		}
		return urlOrigin(raw) + "/***"
	})
	if redacted == text {
		return err
	}
	return &redactedError{text: redacted, err: err}
}
