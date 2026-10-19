package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// ciWorkflow is the workflow whose golangci-lint job these tests read.
var ciWorkflow = filepath.Join("..", "..", ".github", "workflows", "ci.yml")

const lintAction = "golangci/golangci-lint-action"

// The rules the workflow's golangci-lint step is held to.
const (
	ruleNoStep        = "no lint step"
	ruleStepContinues = "continue-on-error"
	ruleVersion       = "exact v2 version"
	ruleActionSha     = "action pinned to a commit"
	ruleActionRelease = "action release comment"
)

var (
	exactV2Release   = regexp.MustCompile(`^v2\.\d+\.\d+$`)
	pinnedLintAction = regexp.MustCompile(`^` + regexp.QuoteMeta(lintAction) + `@[0-9a-f]{40}$`)
	releaseComment   = regexp.MustCompile(`^#\s*v(\d+)\.\d+\.\d+$`)
)

// TestTheCILintJobInstallsAPinnedV2AndCanFail keeps the golangci-lint job in
// the CI workflow from passing without linting.
//
// The job ran golangci/golangci-lint-action@v4 with `version: latest` and
// `continue-on-error: true`. In Actions run 39142024286, for 876b7d0 on main,
// the action resolved latest to golangci-lint v1.64.8, which stopped with
// "can't load config: the Go language version (go1.24) used to build
// golangci-lint is lower than the targeted Go version (1.25)" and exit code 3,
// and the step was reported as successful. Nothing was linted and the job was
// green.
//
// golangci-lint-action v6.5.1 restricted v6 to golangci-lint v1, and v7.0.0
// added golangci-lint v2 support, so the comment beside the pinned action must
// name v7.0.0 or later.
//
// Red-proved by the mutations in TestALintStepThatCannotFailOrIsNotPinnedIsRefused,
// each applied alone to the lint step as this test reads it.
func TestTheCILintJobInstallsAPinnedV2AndCanFail(t *testing.T) {
	problems, err := lintStepProblems(readCIWorkflow(t))
	if err != nil {
		t.Fatalf("%s: %v", ciWorkflow, err)
	}
	for _, p := range problems {
		t.Errorf("%s: %s", ciWorkflow, p.text)
	}
}

// TestALintStepThatCannotFailOrIsNotPinnedIsRefused changes one property of
// the lint step read from the CI workflow at a time, in memory, and checks that
// each change is refused by exactly the rule it breaks.
func TestALintStepThatCannotFailOrIsNotPinnedIsRefused(t *testing.T) {
	mutations := []struct {
		name   string
		rule   string
		mutate func(s lintStep)
	}{
		{"continue-on-error: true", ruleStepContinues, func(s lintStep) {
			setMappingValue(s.step, "continue-on-error", "true")
		}},
		{"version: latest", ruleVersion, func(s lintStep) {
			setMappingValue(mappingValue(s.step, "with"), "version", "latest")
		}},
		{"version: v1.64.8", ruleVersion, func(s lintStep) {
			setMappingValue(mappingValue(s.step, "with"), "version", "v1.64.8")
		}},
		{"version: v2.12, a minor line rather than a release", ruleVersion, func(s lintStep) {
			setMappingValue(mappingValue(s.step, "with"), "version", "v2.12")
		}},
		{"no version", ruleVersion, func(s lintStep) {
			deleteMappingKey(mappingValue(s.step, "with"), "version")
		}},
		{"the action named by its v4 tag", ruleActionSha, func(s lintStep) {
			s.uses.Value = lintAction + "@v4"
		}},
		{"no comment naming the action release", ruleActionRelease, func(s lintStep) {
			s.uses.LineComment = ""
		}},
		{"a comment naming action release v6.5.2", ruleActionRelease, func(s lintStep) {
			s.uses.LineComment = "# v6.5.2"
		}},
		{"the lint step removed", ruleNoStep, func(s lintStep) {
			s.steps.Content = append(s.steps.Content[:s.index:s.index], s.steps.Content[s.index+1:]...)
		}},
	}

	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			doc := readCIWorkflow(t)
			steps, err := findLintSteps(doc)
			if err != nil {
				t.Fatalf("%s: %v", ciWorkflow, err)
			}
			if len(steps) != 1 {
				t.Fatalf("%s has %d steps that use %s; these mutations change exactly one",
					ciWorkflow, len(steps), lintAction)
			}
			if before, _ := lintStepProblems(doc); len(before) != 0 {
				t.Fatalf("%s is refused before any mutation, so a mutation proves nothing; "+
					"see TestTheCILintJobInstallsAPinnedV2AndCanFail", ciWorkflow)
			}

			m.mutate(steps[0])

			problems, err := lintStepProblems(doc)
			if err != nil {
				t.Fatalf("%s after the mutation: %v", ciWorkflow, err)
			}
			if len(problems) != 1 || problems[0].rule != m.rule {
				t.Errorf("with %s, the lint step drew %v; want exactly one %q problem",
					m.name, problems, m.rule)
			}
		})
	}
}

type lintProblem struct {
	rule string
	text string
}

// lintStep is one step that uses golangci-lint-action, with the nodes a
// mutation needs to change it. The comment after `uses: <ref>` is the
// LineComment of the uses node.
type lintStep struct {
	steps *yaml.Node // the job's steps sequence
	index int        // the step's position in steps
	step  *yaml.Node
	uses  *yaml.Node
}

func readCIWorkflow(t *testing.T) *yaml.Node {
	t.Helper()
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("reading %s: %v", ciWorkflow, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("parsing %s: %v", ciWorkflow, err)
	}
	return &doc
}

// findLintSteps returns every step, in any job, that uses golangci-lint-action.
func findLintSteps(doc *yaml.Node) ([]lintStep, error) {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return nil, errors.New("not a single YAML document")
	}
	jobs := mappingValue(doc.Content[0], "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil, errors.New("no jobs mapping")
	}

	var found []lintStep
	for i := 1; i < len(jobs.Content); i += 2 {
		steps := mappingValue(jobs.Content[i], "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			continue
		}
		for j, step := range steps.Content {
			uses := mappingValue(step, "uses")
			if uses == nil || !strings.HasPrefix(uses.Value, lintAction+"@") {
				continue
			}
			found = append(found, lintStep{steps: steps, index: j, step: step, uses: uses})
		}
	}
	return found, nil
}

// lintStepProblems lists what lets a golangci-lint step pass without linting,
// or lets the version it installs change without a commit.
func lintStepProblems(doc *yaml.Node) ([]lintProblem, error) {
	steps, err := findLintSteps(doc)
	if err != nil {
		return nil, err
	}
	if len(steps) == 0 {
		return []lintProblem{{ruleNoStep, "no step uses " + lintAction +
			", which these checks expect to run golangci-lint"}}, nil
	}

	var problems []lintProblem
	for _, s := range steps {
		at := fmt.Sprintf("the golangci-lint step at line %d", s.uses.Line)

		if v := mappingValue(s.step, "continue-on-error"); v != nil && v.Value != "false" {
			problems = append(problems, lintProblem{ruleStepContinues, fmt.Sprintf(
				"%s sets continue-on-error: %s, which reports the step as successful when "+
					"golangci-lint fails; remove it", at, v.Value)})
		}

		if v := mappingValue(mappingValue(s.step, "with"), "version"); v == nil {
			problems = append(problems, lintProblem{ruleVersion, fmt.Sprintf(
				"%s sets no version; pin an exact golangci-lint v2 release, such as v2.12.2", at)})
		} else if !exactV2Release.MatchString(v.Value) {
			problems = append(problems, lintProblem{ruleVersion, fmt.Sprintf(
				"%s asks for golangci-lint %q, which is not an exact v2 release; pin one, "+
					"such as v2.12.2", at, v.Value)})
		}

		if !pinnedLintAction.MatchString(s.uses.Value) {
			problems = append(problems, lintProblem{ruleActionSha, fmt.Sprintf(
				"%s uses %q; pin %s to the full commit sha of a release and name the "+
					"release in a comment, such as # v9.3.0", at, s.uses.Value, lintAction)})
			continue
		}
		comment := strings.TrimSpace(s.uses.LineComment)
		release := releaseComment.FindStringSubmatch(comment)
		if release == nil {
			problems = append(problems, lintProblem{ruleActionRelease, fmt.Sprintf(
				"%s pins %s to a commit with no comment naming its release, such as "+
					"# v9.3.0; it has %q", at, lintAction, comment)})
			continue
		}
		if major, err := strconv.Atoi(release[1]); err != nil || major < 7 {
			problems = append(problems, lintProblem{ruleActionRelease, fmt.Sprintf(
				"%s names %s %s, which is before v7.0.0, the release that added "+
					"golangci-lint v2 support", at, lintAction, strings.TrimPrefix(comment, "#"))})
		}
	}
	return problems, nil
}

// mappingValue returns the value node for key in a YAML mapping, or nil when n
// is not a mapping or has no such key.
func mappingValue(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func setMappingValue(n *yaml.Node, key, value string) {
	if v := mappingValue(n, key); v != nil {
		v.Kind, v.Tag, v.Value = yaml.ScalarNode, "", value
		return
	}
	n.Content = append(n.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Value: value})
}

func deleteMappingKey(n *yaml.Node, key string) {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			n.Content = append(n.Content[:i:i], n.Content[i+2:]...)
			return
		}
	}
}
