package main

import (
	"os"

	"github.com/csnp/qramm-tls-analyzer/internal/sanitize"
	"github.com/spf13/cobra"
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

// completionWords puts each word of a completion request in the form of an error
// message. cobra repeats them in an error that it writes to os.Stderr itself,
// past errorLines.
//
// cobra calls it before the request, with the slice that the request then reads.
func completionWords(cmd *cobra.Command, args []string) {
	if cmd.Name() != cobra.ShellCompRequestCmd {
		return
	}
	for i, arg := range args {
		args[i] = sanitize.LogText(sanitize.ForReport(arg, sanitize.MaxReportDetail))
	}
}
