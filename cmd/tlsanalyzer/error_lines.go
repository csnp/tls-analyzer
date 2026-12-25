package main

import (
	"os"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
)

// errorLines is the stream cobra prints an error on: stderr, with the message in
// the form of sanitize.LogText. An error repeats text from the invocation, from
// a policy file or from a server.
//
// The notes and the progress line go to stderr as they are. The only such text
// in them is a target that passed the target check, and no mark passes it.
type errorLines struct{}

func (errorLines) Write(p []byte) (int, error) {
	if _, err := os.Stderr.WriteString(sanitize.LogText(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
