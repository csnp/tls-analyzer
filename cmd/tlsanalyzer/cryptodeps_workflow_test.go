package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The cryptodeps workflow scans this module's go.mod for quantum-vulnerable
// dependencies on every pull request and every push to main, and fails the job
// when the scan finds one. A second scan reads a committed go.mod that declares
// a quantum-vulnerable module, and the last step fails the job unless that scan
// failed with exit code 1, so every run also shows that the scan can fail.
//
// The tests read the workflow as text. cryptodepsWorkflowProblems holds each
// property that makes the job a control, and
// TestCryptodepsWorkflowCheckRejectsWeakerWorkflows removes or weakens each
// property in a copy of the file and requires the check to report it.

const (
	cryptodepsWorkflowPath = ".github/workflows/cryptodeps.yml"
	cryptodepsFixturePath  = "test/fixtures/cryptodeps/vulnerable/go.mod"
	cryptodepsActionRepo   = "csnp/cryptodeps"
	cryptodepsJobName      = "Quantum-vulnerable dependencies"
	cryptodepsMaxTimeout   = 10

	// cryptodepsOwnAction is true only in the action's own repository, whose
	// workflow also runs the action from the checkout with uses: ./.
	cryptodepsOwnAction = false
)

var (
	// workflowPinnedUse is a uses: value pinned to a full commit sha.
	workflowPinnedUse = regexp.MustCompile(`^([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([0-9a-f]{40})$`)

	// workflowReleaseTag is the release tag written beside a pinned sha.
	workflowReleaseTag = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

	// workflowKeyLine is a mapping key and the value after it, if any.
	workflowKeyLine = regexp.MustCompile(`^([A-Za-z0-9_-]+):(?:[ ]+(.*))?$`)

	// cryptodepsPublishedUseLine is a step line that runs the published action
	// pinned to a commit sha, with the release tag beside it.
	cryptodepsPublishedUseLine = regexp.MustCompile(`^\s*(?:-\s+)?uses:\s+csnp/cryptodeps@[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+\s*$`)

	// cryptodepsAnyUseLine is any step line that names the action.
	cryptodepsAnyUseLine = regexp.MustCompile(`uses:\s*["']?[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]*cryptodeps\b`)
)

// cryptodepsRepoFile reads a file by its path from the repository root. Go
// runs a package's tests in the package directory, two levels below the root.
func cryptodepsRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("reading %s: %v", rel, err)
	}
	return string(b)
}

// workflowNode is one line of a workflow file that holds a mapping key or a
// list item, with the lines nested under it as children.
type workflowNode struct {
	line      int
	indent    int    // column of the key, or of the "-" of a list item
	keyIndent int    // column of the key, after the "- " of a list item
	item      bool   // the line starts a list item
	key       string // empty for a list item that holds a bare value
	value     string // the value after "key:", without its comment or quotes
	comment   string // the text of a trailing " # comment"
	block     string // the lines of a | or > block scalar
	children  []*workflowNode
}

// get returns the node for key in the mapping n holds. A list item's mapping
// starts on the item's own line.
func (n *workflowNode) get(key string) *workflowNode {
	if n == nil {
		return nil
	}
	if n.item && n.key == key {
		return n
	}
	for _, c := range n.children {
		if !c.item && c.key == key && (!n.item || c.indent == n.keyIndent) {
			return c
		}
	}
	return nil
}

// nested returns the lines directly under n, or none when n is absent.
func (n *workflowNode) nested() []*workflowNode {
	if n == nil {
		return nil
	}
	return n.children
}

// items returns the list items directly under n.
func (n *workflowNode) items() []*workflowNode {
	if n == nil {
		return nil
	}
	var out []*workflowNode
	for _, c := range n.children {
		if c.item {
			out = append(out, c)
		}
	}
	return out
}

// values returns the scalars of a list: a flow list such as [main], a single
// scalar, or the bare items of a block list.
func (n *workflowNode) values() []string {
	if n == nil {
		return nil
	}
	if list, ok := workflowFlowList(n.value); ok {
		return list
	}
	if n.value != "" {
		return []string{n.value}
	}
	var out []string
	for _, c := range n.items() {
		if c.key == "" {
			out = append(out, c.value)
		}
	}
	return out
}

// script returns the text of a run: value, whether written inline or as a
// block scalar.
func (n *workflowNode) script() string {
	if n == nil {
		return ""
	}
	if n.block != "" {
		return n.block
	}
	return n.value
}

func workflowFlowList(v string) ([]string, bool) {
	v = strings.TrimSpace(v)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, "]") {
		return nil, false
	}
	var out []string
	for _, s := range strings.Split(v[1:len(v)-1], ",") {
		if s = unquoteWorkflowValue(s); s != "" {
			out = append(out, s)
		}
	}
	return out, true
}

func unquoteWorkflowValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// splitWorkflowComment splits a line at the first " #" outside quotes.
func splitWorkflowComment(s string) (body, comment string) {
	var quote byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return strings.TrimRight(s[:i], " "), strings.TrimSpace(s[i+1:])
		}
	}
	return strings.TrimRight(s, " "), ""
}

// parseWorkflow reads the part of YAML a workflow file uses: block mappings,
// block lists, plain and quoted scalars, flow lists such as [main], and | or >
// block scalars. The root's children are the top-level keys. A line outside
// that part is returned as a problem, so the check fails on a file it cannot
// read rather than passing it unread.
func parseWorkflow(text string) (*workflowNode, []string) {
	root := &workflowNode{indent: -1, keyIndent: -1}
	stack := []*workflowNode{root}
	var problems []string
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimLeft(raw, " ")
		if strings.TrimSpace(trimmed) == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "\t") {
			problems = append(problems, fmt.Sprintf("%s:%d: indented with a tab", cryptodepsWorkflowPath, i+1))
			continue
		}
		n := &workflowNode{line: i + 1, indent: len(raw) - len(trimmed)}
		rest := trimmed
		if rest == "-" || strings.HasPrefix(rest, "- ") {
			n.item = true
			rest = strings.TrimLeft(rest[1:], " ")
		}
		n.keyIndent = len(raw) - len(rest)
		body, comment := splitWorkflowComment(rest)
		n.comment = comment
		if m := workflowKeyLine.FindStringSubmatch(body); m != nil {
			n.key, n.value = m[1], unquoteWorkflowValue(m[2])
		} else if n.item && !strings.Contains(body, ": ") {
			n.value = unquoteWorkflowValue(body)
		} else {
			problems = append(problems, fmt.Sprintf("%s:%d: not a key, a list item or a comment: %q", cryptodepsWorkflowPath, i+1, raw))
			continue
		}
		if n.item && n.key != "" && n.value == "" {
			problems = append(problems, fmt.Sprintf("%s:%d: a list item opens with a nested mapping; write its scalar keys first", cryptodepsWorkflowPath, i+1))
			continue
		}
		if strings.HasPrefix(n.value, "|") || strings.HasPrefix(n.value, ">") {
			var block []string
			for i+1 < len(lines) {
				next := lines[i+1]
				nextTrimmed := strings.TrimLeft(next, " ")
				if strings.TrimSpace(nextTrimmed) != "" && len(next)-len(nextTrimmed) <= n.keyIndent {
					break
				}
				block = append(block, next)
				i++
			}
			n.block = strings.Join(block, "\n")
		}
		for len(stack) > 1 && stack[len(stack)-1].indent >= n.indent {
			stack = stack[:len(stack)-1]
		}
		parent := stack[len(stack)-1]
		parent.children = append(parent.children, n)
		stack = append(stack, n)
	}
	return root, problems
}

// cryptodepsWorkflowProblems returns one message for each property the
// workflow text lacks among those that make its job scan every change and
// fail on a quantum-vulnerable dependency. ownAction is true in the action's
// own repository, where each scan also runs with uses: ./.
func cryptodepsWorkflowProblems(text string, ownAction bool) []string {
	root, problems := parseWorkflow(text)
	report := func(n *workflowNode, format string, args ...interface{}) {
		where := cryptodepsWorkflowPath
		if n != nil && n.line > 0 {
			where = fmt.Sprintf("%s:%d", where, n.line)
		}
		problems = append(problems, where+": "+fmt.Sprintf(format, args...))
	}

	// The job runs on every pull request and on every push to main.
	on := root.get("on")
	if on == nil {
		report(nil, "names no on: triggers; the job runs on pull_request and on push")
	} else {
		filters := map[string][]*workflowNode{}
		if names, ok := workflowFlowList(on.value); ok {
			for _, name := range names {
				filters[name] = nil
			}
		} else if on.value != "" {
			filters[on.value] = nil
		} else {
			for _, c := range on.children {
				filters[c.key] = c.children
			}
		}
		for _, event := range []string{"pull_request", "push"} {
			fs, ok := filters[event]
			if !ok {
				report(on, "does not run on %s, so a change that arrives as a %s is not scanned", event, event)
				continue
			}
			for _, f := range fs {
				if f.key != "branches" {
					report(f, "%s carries a %s filter, so a change it leaves out is not scanned", event, f.key)
					continue
				}
				if !containsWorkflowValue(f.values(), "main") {
					report(f, "%s runs only on branches %v, which leaves out main", event, f.values())
				}
			}
		}
	}

	if p := root.get("permissions"); p != nil {
		readOnly := p.value == "" || p.value == "{}" || p.value == "read-all"
		for _, c := range p.children {
			if c.value != "read" && c.value != "none" {
				readOnly = false
			}
		}
		if !readOnly {
			report(p, "the workflow's permissions grant more than read access")
		}
	}

	jobs := root.get("jobs")
	if jobs == nil || len(jobs.children) == 0 {
		report(jobs, "defines no job")
		return problems
	}
	if len(jobs.children) > 1 {
		report(jobs, "defines %d jobs; it holds the one job %q", len(jobs.children), cryptodepsJobName)
	}
	job := jobs.children[0]
	if name := job.get("name"); name == nil || name.value != cryptodepsJobName {
		report(job, "the job is not named %q", cryptodepsJobName)
	}
	if tm := job.get("timeout-minutes"); tm == nil {
		report(job, "the job sets no timeout-minutes, so a scan that hangs holds a runner for the 360-minute default")
	} else if m, err := strconv.Atoi(tm.value); err != nil || m < 1 || m > cryptodepsMaxTimeout {
		report(tm, "timeout-minutes is %q; the job's limit is a whole number of minutes from 1 to %d", tm.value, cryptodepsMaxTimeout)
	}
	perm := job.get("permissions")
	switch {
	case perm == nil:
		report(job, "the job sets no permissions, so its token gets the repository default; the job needs contents: read and nothing more")
	case perm.value != "" || len(perm.children) != 1 || perm.children[0].key != "contents" || perm.children[0].value != "read":
		report(perm, "the job's permissions are not exactly contents: read")
	}
	for _, key := range []string{"if", "continue-on-error"} {
		if n := job.get(key); n != nil {
			report(n, "the job sets %s: %s, which lets the job pass without a scan that can fail", key, n.value)
		}
	}

	steps := job.get("steps").items()
	if len(steps) == 0 {
		report(job, "the job has no steps")
		return problems
	}

	type scan struct {
		own  bool
		step *workflowNode
	}
	var moduleScans, fixtureScans []scan
	controlIDs := map[string]int{}
	lastControl := -1
	pinnedSHA, pinnedTag := "", ""
	for idx, step := range steps {
		if run := step.get("run"); run != nil && strings.Contains(run.script(), "${{") {
			report(run, "the script holds a ${{ }} expression; a value reaches run: through env:, where the shell cannot read it as code")
		}
		uses := step.get("uses")
		if uses == nil {
			continue
		}
		own := uses.value == "./"
		release := "" // the release tag beside a well-formed pin
		if own {
			if !ownAction {
				report(uses, "runs uses: ./, but this repository does not define the action")
				continue
			}
		} else {
			repo := strings.SplitN(uses.value, "@", 2)[0]
			m := workflowPinnedUse.FindStringSubmatch(uses.value)
			switch {
			case m == nil:
				report(uses, "uses %s, which is not pinned to a full 40-character commit sha; a tag or a branch can be moved to other code", uses.value)
			case !workflowReleaseTag.MatchString(uses.comment):
				report(uses, "pins %s to a commit sha without the release tag beside it (# vX.Y.Z), so the release it runs cannot be read from the file", repo)
			default:
				release = uses.comment
			}
			if strings.HasSuffix(repo, "cryptodeps") && repo != cryptodepsActionRepo {
				report(uses, "names %s; the action is published at %s, and GitHub does not redirect an action reference to a renamed repository", repo, cryptodepsActionRepo)
				continue
			}
			if repo != cryptodepsActionRepo {
				continue
			}
			if m != nil {
				if pinnedSHA == "" {
					pinnedSHA, pinnedTag = m[2], uses.comment
				} else if m[2] != pinnedSHA || uses.comment != pinnedTag {
					report(uses, "pins %s # %s, but an earlier step pins %s # %s; every step runs the same release", m[2], uses.comment, pinnedSHA, pinnedTag)
				}
			}
		}

		with := step.get("with")
		if !own {
			switch v := with.get("version"); {
			case v == nil:
				report(step, "runs the published action without a version input, so the scanner it installs is whatever release is latest, not the pinned one")
			case release != "" && v.value != release:
				report(v, "installs the scanner at %s, but the action is pinned to %s; both come from one release", v.value, release)
			}
		}
		switch failOn := with.get("fail-on"); {
		case failOn == nil:
			report(step, "sets no fail-on input; the step names the threshold that fails the job on a finding")
		case failOn.value != "vulnerable" && failOn.value != "partial" && failOn.value != "any":
			report(failOn, "fail-on is %q, which does not fail the job on a quantum-vulnerable dependency", failOn.value)
		}
		if n := step.get("if"); n != nil {
			report(n, "the scan runs only if %s", n.value)
		}
		continueOnError := step.get("continue-on-error")
		path := ""
		if p := with.get("path"); p != nil {
			path = strings.TrimPrefix(p.value, "./")
		}
		switch path {
		case "go.mod":
			if continueOnError != nil && continueOnError.value != "false" {
				report(continueOnError, "the scan of go.mod continues on error, so a finding does not fail the job")
			}
			moduleScans = append(moduleScans, scan{own, step})
		case cryptodepsFixturePath:
			if continueOnError == nil || continueOnError.value != "true" {
				report(step, "the fixture scan does not set continue-on-error: true, so the step that checks its result never runs")
			}
			if id := step.get("id"); id == nil || id.value == "" {
				report(step, "the fixture scan has no id, so no later step can read its result")
			} else {
				controlIDs[id.value] = idx
			}
			fixtureScans = append(fixtureScans, scan{own, step})
			lastControl = idx
		default:
			report(step, "scans %q; a scan here reads go.mod or the fixture %s", path, cryptodepsFixturePath)
		}
	}

	forms := []bool{false}
	if ownAction {
		forms = []bool{true, false}
	}
	for _, own := range forms {
		label := "the published action"
		if own {
			label = "the action from this commit (uses: ./)"
		}
		var module, fixture bool
		for _, s := range moduleScans {
			module = module || s.own == own
		}
		for _, s := range fixtureScans {
			fixture = fixture || s.own == own
		}
		if !module {
			report(job, "no step scans go.mod with %s", label)
		}
		if !fixture {
			report(job, "no step scans %s with %s, so nothing shows that the scan can fail", cryptodepsFixturePath, label)
		}
	}

	// A step after the fixture scans fails the job unless each of them failed
	// with exit code 1.
	if len(controlIDs) > 0 {
		var candidates []*workflowNode
		for idx, step := range steps {
			if idx > lastControl && step.get("run") != nil && step.get("uses") == nil {
				candidates = append(candidates, step)
			}
		}
		if len(candidates) == 0 {
			report(job, "no step after the fixture scans checks that they failed")
		} else {
			best := candidates[0]
			for _, c := range candidates {
				for _, e := range c.get("env").nested() {
					if strings.Contains(e.value, "steps.") {
						best = c
					}
				}
			}
			for _, gap := range fixtureCheckGaps(best, controlIDs) {
				report(best, "the step that checks the fixture scans %s", gap)
			}
		}
	}
	return problems
}

// fixtureCheckGaps returns what the step lacks to fail the job unless each
// fixture scan named in ids ended in failure with exit code 1.
func fixtureCheckGaps(step *workflowNode, ids map[string]int) []string {
	var gaps []string
	if n := step.get("if"); n != nil {
		gaps = append(gaps, fmt.Sprintf("runs only if %s", n.value))
	}
	if n := step.get("continue-on-error"); n != nil && n.value != "false" {
		gaps = append(gaps, "continues on error")
	}
	env := map[string]string{}
	for _, e := range step.get("env").nested() {
		expr := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(e.value, "${{"), "}}"))
		env[expr] = e.key
	}
	script := step.get("run").script()
	for id := range ids {
		for _, want := range []struct{ expr, value string }{
			{"steps." + id + ".outcome", "failure"},
			{"steps." + id + ".outputs.exit-code", "1"},
		} {
			name, ok := env[want.expr]
			if !ok {
				gaps = append(gaps, fmt.Sprintf("does not read ${{ %s }} into its env", want.expr))
				continue
			}
			if test := fmt.Sprintf(`[ "$%s" != "%s" ]`, name, want.value); !strings.Contains(script, test) {
				gaps = append(gaps, fmt.Sprintf("does not test %s", test))
			}
		}
	}
	if !strings.Contains(script, "exit 1") {
		gaps = append(gaps, "has no exit 1")
	}
	for _, weak := range []string{"&&", "exit 0", "|| true", "set +e"} {
		if strings.Contains(script, weak) {
			gaps = append(gaps, fmt.Sprintf("holds %q, which can let a failed check pass", weak))
		}
	}
	return gaps
}

func containsWorkflowValue(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}

// TestCryptodepsWorkflowScansEveryChangeAndFailsOnAFinding holds the workflow
// to the properties in cryptodepsWorkflowProblems.
func TestCryptodepsWorkflowScansEveryChangeAndFailsOnAFinding(t *testing.T) {
	text := cryptodepsRepoFile(t, cryptodepsWorkflowPath)
	for _, p := range cryptodepsWorkflowProblems(text, cryptodepsOwnAction) {
		t.Error(p)
	}
}

// TestCryptodepsWorkflowPinsThePublishedActionToACommitSha reads every line
// that names the action, without the parser above: each one runs the
// published action at a full commit sha with its release tag beside it.
func TestCryptodepsWorkflowPinsThePublishedActionToACommitSha(t *testing.T) {
	text := cryptodepsRepoFile(t, cryptodepsWorkflowPath)
	published := 0
	for i, line := range strings.Split(text, "\n") {
		switch {
		case cryptodepsPublishedUseLine.MatchString(line):
			published++
		case cryptodepsAnyUseLine.MatchString(line):
			t.Errorf("%s:%d: %s; write uses: %s@<full commit sha> # v<X.Y.Z>",
				cryptodepsWorkflowPath, i+1, strings.TrimSpace(line), cryptodepsActionRepo)
		}
	}
	if published == 0 {
		t.Errorf("%s runs the published action nowhere as uses: %s@<full commit sha> # v<X.Y.Z>",
			cryptodepsWorkflowPath, cryptodepsActionRepo)
	}
}

// TestCryptodepsFixtureDeclaresAQuantumVulnerableModule keeps the fixture the
// workflow's control scans: a go.mod that requires golang.org/x/crypto, whose
// Ed25519 and X25519 the cryptodeps database lists as quantum-vulnerable.
func TestCryptodepsFixtureDeclaresAQuantumVulnerableModule(t *testing.T) {
	text := cryptodepsRepoFile(t, cryptodepsFixturePath)
	if !regexp.MustCompile(`(?m)^module[ \t]+\S+[ \t]*$`).MatchString(text) {
		t.Errorf("%s declares no module", cryptodepsFixturePath)
	}
	if !regexp.MustCompile(`(?m)^(?:require[ \t]+|[ \t]+)golang\.org/x/crypto[ \t]+v[0-9]+\.[0-9]+\.[0-9]+[ \t]*$`).MatchString(text) {
		t.Errorf("%s does not require golang.org/x/crypto at a release version", cryptodepsFixturePath)
	}
}

// workflowMutation is a weaker copy of the workflow that the check must
// reject: each edit replaces the first occurrence of old, or every occurrence
// when all is set.
type workflowMutation struct {
	name  string
	edits []workflowEdit
}

type workflowEdit struct {
	old, new string
	all      bool
}

func applyWorkflowEdits(t *testing.T, text string, edits []workflowEdit) string {
	t.Helper()
	for _, e := range edits {
		if !strings.Contains(text, e.old) {
			t.Fatalf("the workflow no longer contains %q; update this mutation to the current file", e.old)
		}
		if e.all {
			text = strings.ReplaceAll(text, e.old, e.new)
		} else {
			text = strings.Replace(text, e.old, e.new, 1)
		}
	}
	return text
}

// workflowStep returns the text of the step whose first line is
// "- name: <name>", up to the next item at its indentation or the end of the
// list, including the blank line after it.
func workflowStep(t *testing.T, text, name string) string {
	t.Helper()
	lines := strings.SplitAfter(text, "\n")
	for i, l := range lines {
		trimmed := strings.TrimLeft(l, " ")
		if strings.TrimRight(trimmed, "\n") != "- name: "+name {
			continue
		}
		indent := len(l) - len(trimmed)
		end := i + 1
		for ; end < len(lines); end++ {
			next := strings.TrimLeft(lines[end], " ")
			if strings.TrimSpace(next) != "" && len(lines[end])-len(next) <= indent {
				break
			}
		}
		return strings.Join(lines[i:end], "")
	}
	t.Fatalf("the workflow has no step named %q; update this mutation to the current file", name)
	return ""
}

// withStepKey returns an edit that adds "key: value" as the first key after
// the name of the step called name.
func withStepKey(t *testing.T, text, name, key, value string) workflowEdit {
	t.Helper()
	step := workflowStep(t, text, name)
	first := strings.SplitAfter(step, "\n")[0]
	indent := strings.Repeat(" ", len(first)-len(strings.TrimLeft(first, " "))+2)
	return workflowEdit{old: step, new: first + indent + key + ": " + value + "\n" + step[len(first):]}
}

// withoutStepKey returns an edit that removes the line "key: value" from the
// step called name.
func withoutStepKey(t *testing.T, text, name, key, value string) workflowEdit {
	t.Helper()
	step := workflowStep(t, text, name)
	var kept []string
	removed := false
	for _, l := range strings.SplitAfter(step, "\n") {
		if !removed && strings.TrimSpace(l) == key+": "+value {
			removed = true
			continue
		}
		kept = append(kept, l)
	}
	if !removed {
		t.Fatalf("the step %q has no line %q; update this mutation to the current file", name, key+": "+value)
	}
	return workflowEdit{old: step, new: strings.Join(kept, "")}
}

// TestCryptodepsWorkflowCheckRejectsWeakerWorkflows shows that each property
// the check holds is one it can see fail: every mutation below removes or
// weakens one of them in a copy of the workflow, and the check must report a
// problem for each copy.
func TestCryptodepsWorkflowCheckRejectsWeakerWorkflows(t *testing.T) {
	text := cryptodepsRepoFile(t, cryptodepsWorkflowPath)
	if problems := cryptodepsWorkflowProblems(text, cryptodepsOwnAction); len(problems) > 0 {
		t.Fatalf("the workflow itself fails the check, so the mutations below would show nothing:\n%s",
			strings.Join(problems, "\n"))
	}
	pin := regexp.MustCompile(`csnp/cryptodeps@[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+`).FindString(text)
	if pin == "" {
		t.Fatalf("%s pins the published action nowhere", cryptodepsWorkflowPath)
	}
	sha := strings.TrimPrefix(strings.SplitN(pin, " ", 2)[0], cryptodepsActionRepo+"@")
	tag := pin[strings.LastIndex(pin, " ")+1:]
	checkout := regexp.MustCompile(`actions/checkout@[0-9a-f]{40} # v[0-9]+\.[0-9]+\.[0-9]+`).FindString(text)
	if checkout == "" {
		t.Fatalf("%s pins actions/checkout nowhere", cryptodepsWorkflowPath)
	}

	const (
		moduleScan = "Scan go.mod for quantum-vulnerable dependencies"
		control    = "Scan the vulnerable fixture, which must fail"
		check      = "Require the fixture scan to have failed with exit code 1"
	)
	moduleStep := workflowStep(t, text, moduleScan)

	mutations := []workflowMutation{
		{"the action at a floating major tag", []workflowEdit{{pin, cryptodepsActionRepo + "@v1", true}}},
		{"the action at a release tag", []workflowEdit{{pin, cryptodepsActionRepo + "@" + tag, true}}},
		{"the action at a branch", []workflowEdit{{pin, cryptodepsActionRepo + "@main", true}}},
		{"the action at a short sha", []workflowEdit{{pin, cryptodepsActionRepo + "@" + sha[:7] + " # " + tag, true}}},
		{"the action at a sha with no release tag beside it", []workflowEdit{{pin, cryptodepsActionRepo + "@" + sha, true}}},
		{"the action under the repository's former name", []workflowEdit{{pin, "csnp/qramm-cryptodeps@" + sha + " # " + tag, true}}},
		{"the module scan at a tag while the fixture scan keeps the sha", []workflowEdit{{moduleStep, strings.Replace(moduleStep, pin, cryptodepsActionRepo+"@"+tag, 1), false}}},
		{"the action run from this repository, which does not define it", []workflowEdit{{"uses: " + pin, "uses: ./", false}}},
		{"the checkout action at a floating tag", []workflowEdit{{checkout, "actions/checkout@v4", false}}},
		{"the module scan with fail-on: none", []workflowEdit{{moduleStep, strings.Replace(moduleStep, "fail-on: vulnerable", "fail-on: none", 1), false}}},
		{"the module scan without fail-on", []workflowEdit{withoutStepKey(t, text, moduleScan, "fail-on", "vulnerable")}},
		{"the module scan continuing on error", []workflowEdit{withStepKey(t, text, moduleScan, "continue-on-error", "true")}},
		{"the module scan behind a condition", []workflowEdit{withStepKey(t, text, moduleScan, "if", "false")}},
		{"the module scan reading the whole tree", []workflowEdit{{moduleStep, strings.Replace(moduleStep, "path: go.mod", "path: .", 1), false}}},
		{"the module scan installing the latest scanner", []workflowEdit{{moduleStep, strings.Replace(moduleStep, "version: "+tag, "version: latest", 1), false}}},
		{"the module scan without a version input", []workflowEdit{withoutStepKey(t, text, moduleScan, "version", tag)}},
		{"no module scan", []workflowEdit{{moduleStep, "", false}}},
		{"no fixture scan", []workflowEdit{{workflowStep(t, text, control), "", false}}},
		{"the fixture scan reading go.mod", []workflowEdit{{"path: " + cryptodepsFixturePath, "path: go.mod", false}}},
		{"the fixture scan stopping the job", []workflowEdit{withoutStepKey(t, text, control, "continue-on-error", "true")}},
		{"the fixture scan with fail-on: none", []workflowEdit{{workflowStep(t, text, control), strings.Replace(workflowStep(t, text, control), "fail-on: vulnerable", "fail-on: none", 1), false}}},
		{"no check of the fixture scan", []workflowEdit{{workflowStep(t, text, check), "", false}}},
		{"the check accepting success", []workflowEdit{{`!= "failure"`, `!= "success"`, false}}},
		{"the check ignoring the exit code", []workflowEdit{{` || [ "$CONTROL_EXIT_CODE" != "1" ]`, "", false}}},
		{"the check exiting 0", []workflowEdit{{"exit 1", "exit 0", false}}},
		{"the check joining its tests with &&", []workflowEdit{{`" ] || [ "`, `" ] && [ "`, false}}},
		{"the check behind a condition", []workflowEdit{withStepKey(t, text, check, "if", "false")}},
		{"the check continuing on error", []workflowEdit{withStepKey(t, text, check, "continue-on-error", "true")}},
		{"the check reading the outcome through an expression in its script", []workflowEdit{{`"$CONTROL_OUTCOME" != "failure"`, `"${{ steps.control.outcome }}" != "failure"`, false}}},
		{"no pull_request trigger", []workflowEdit{{"  pull_request:\n", "", false}}},
		{"no push trigger", []workflowEdit{{"  push:\n    branches: [main]\n", "", false}}},
		{"pull_request limited to some paths", []workflowEdit{{"  pull_request:\n", "  pull_request:\n    paths: [docs/**]\n", false}}},
		{"push leaving out main", []workflowEdit{{"branches: [main]", "branches: [release]", false}}},
		{"contents: write", []workflowEdit{{"      contents: read\n", "      contents: write\n", false}}},
		{"an extra write permission", []workflowEdit{{"      contents: read\n", "      contents: read\n      pull-requests: write\n", false}}},
		{"no job permissions", []workflowEdit{{"    permissions:\n      contents: read\n", "", false}}},
		{"write-all for the workflow", []workflowEdit{{"\njobs:\n", "\npermissions: write-all\n\njobs:\n", false}}},
		{"no timeout", []workflowEdit{{"    timeout-minutes: 10\n", "", false}}},
		{"the platform's six-hour timeout", []workflowEdit{{"timeout-minutes: 10", "timeout-minutes: 360", false}}},
		{"the job continuing on error", []workflowEdit{{"    timeout-minutes: 10\n", "    timeout-minutes: 10\n    continue-on-error: true\n", false}}},
		{"the job behind a condition", []workflowEdit{{"    timeout-minutes: 10\n", "    timeout-minutes: 10\n    if: false\n", false}}},
		{"the job under another name", []workflowEdit{{"    name: " + cryptodepsJobName + "\n", "    name: Dependencies\n", false}}},
	}
	for _, m := range mutations {
		m := m
		t.Run(m.name, func(t *testing.T) {
			mutated := applyWorkflowEdits(t, text, m.edits)
			if mutated == text {
				t.Fatal("the mutation left the workflow unchanged")
			}
			problems := cryptodepsWorkflowProblems(mutated, cryptodepsOwnAction)
			if len(problems) == 0 {
				t.Errorf("the check passed a workflow with %s", m.name)
			}
			for _, p := range problems {
				t.Log(p)
			}
		})
	}
}
