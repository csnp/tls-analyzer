package sanitize

import "regexp"

// unseen matches a color code, a control character, a format character (class Cf)
// or a mark that goes on the character before it (classes Mn and Me). A tab, a
// line end and U+0085 are blanks instead, and an escape character counts only as
// the start of a color code.
//
// ForReport turns the control characters of a name into blanks. They count here all
// the same, for a line that is added later and prints a name without ForReport.
const unseen = `(?:\x1b\[[0-9;]*m|[\x00-\x08\x0e-\x1a\x1c-\x1f\x7f-\x{84}\x{86}-\x{9f}\p{Cf}\p{Mn}\p{Me}])`

var (
	bracketMark = regexp.MustCompile(`(#` + unseen + `*#)((?:[A-Za-z]|` + unseen + `)*\[)`)
	colonMark   = regexp.MustCompile(`((?:^|[\n\r])(?:[\t-\r\x{85}\p{Z}]|` + unseen + `)*:)(` + unseen + `*:)`)
)

// LogText returns finished output, a report or an error message, with a blank
// inside each of two marks: "##" in front of a bracket, with or without letters
// in between, as in "##[" and "##vso[", and "::" at the start of a line. No line
// of the output then holds the first or, blanks aside, starts with the second.
//
// What unseen matches does not hide a mark, because a program that reads the
// output may leave it out.
//
// The rule works on the finished text and not on each value in it. Only the
// finished text shows where a line starts, since the text report wraps long
// values, and a line that is added to a report later needs no call of its own.
func LogText(text string) string {
	text = bracketMark.ReplaceAllString(text, "${1} ${2}")
	return colonMark.ReplaceAllString(text, "${1} ${2}")
}
