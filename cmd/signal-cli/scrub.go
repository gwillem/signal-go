package main

import (
	"io"
	"regexp"
)

// log.Logger writes a complete line at a time. Redact entire values for
// free-form fields and remove identifiers even inside URLs and file names.
type scrubWriter struct{ out io.Writer }

var sensitiveLogValue = regexp.MustCompile(`(?i)(?:\b(?:name|body|password|token|key|fingerprint|authorization|message|number)[:= ]|group name for |members in group |sgnl:|https?://|wss?://|opening database path=)[^\n]*|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|\+?[0-9]{6,}|[0-9a-f]{8,}|[A-Za-z0-9/_+=-]{32,}`)

func (w scrubWriter) Write(data []byte) (int, error) {
	clean := sensitiveLogValue.ReplaceAll(data, []byte("[redacted]"))
	n, err := w.out.Write(clean)
	if err == nil && n != len(clean) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return 0, err
	}
	return len(data), nil
}
