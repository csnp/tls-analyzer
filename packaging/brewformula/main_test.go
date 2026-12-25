package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// stubDigest stands in for a sha256 digest: 64 copies of one hex digit, so
// each archive in a test checksums.txt has a digest that is easy to tell apart.
func stubDigest(digit string) string {
	return strings.Repeat(digit, 64)
}

// publishedChecksums is a checksums.txt in the shape the release workflow
// writes: sha256sum output for the five archives, sorted by name.
func publishedChecksums() string {
	return stubDigest("1") + "  tlsanalyzer-darwin-amd64.tar.gz\n" +
		stubDigest("2") + "  tlsanalyzer-darwin-arm64.tar.gz\n" +
		stubDigest("3") + "  tlsanalyzer-linux-amd64.tar.gz\n" +
		stubDigest("4") + "  tlsanalyzer-linux-arm64.tar.gz\n" +
		stubDigest("5") + "  tlsanalyzer-windows-amd64.zip\n"
}

// publishedFormula is the formula of release 0.4.1 with the digests above.
// "ruby -c" checks the file by itself.
func publishedFormula(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("testdata", "tlsanalyzer.rb"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// TestFormulaIsTheFileInTestdata compares the whole formula, so that no line of
// it changes without that file: the version, the license, the program Homebrew
// installs, the test it runs on it.
func TestFormulaIsTheFileInTestdata(t *testing.T) {
	out, err := formula("0.4.1", []byte(publishedChecksums()))
	if err != nil {
		t.Fatalf("formula: %v", err)
	}
	if string(out) != publishedFormula(t) {
		t.Errorf("the formula differs from testdata/tlsanalyzer.rb. It reads:\n%s", out)
	}
}

// TestContributingRendersTheFormula runs the commands CONTRIBUTING.md gives for
// the formula. They end with "Syntax OK" and the name of a file only when that
// file is the formula of the release in VERSION. The archive names carry no
// version, so nothing would show that one release's digests went with the
// addresses of another: the version has to be typed once.
func TestContributingRendersTheFormula(t *testing.T) {
	for _, tool := range []string{"bash", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH", tool)
		}
	}
	root := filepath.Join("..", "..")
	body, err := os.ReadFile(filepath.Join(root, "CONTRIBUTING.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)```bash\n *VERSION=0\\.x\\.0\n(.*?brewformula.*?)```").FindSubmatch(body)
	if m == nil {
		t.Fatal("CONTRIBUTING.md has no bash block that sets VERSION=0.x.0 and then runs packaging/brewformula")
	}
	block := "VERSION=0.4.1\n" + string(m[1])
	if want := "`Formula/tlsanalyzer.rb`"; !strings.Contains(string(body), want) {
		t.Errorf("CONTRIBUTING.md does not put the formula in %s, where Homebrew looks for csnp/tap/tlsanalyzer", want)
	}

	for name, tt := range map[string]struct {
		checksums string // what the release publishes, or "" for nothing
		renders   bool
	}{
		"the release's checksums.txt":     {publishedChecksums(), true},
		"a checksums.txt without a digit": {publishedChecksums()[1:], false},
		"no checksums.txt":                {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			tools, work, published := t.TempDir(), t.TempDir(), filepath.Join(t.TempDir(), "checksums.txt")
			if tt.checksums != "" {
				if err := os.WriteFile(published, []byte(tt.checksums), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for tool, script := range map[string]string{
				"mktemp": `[ "$1" = -d ] && echo "` + work + `"`,
				"curl": `[ "$#" = 4 ] && [ "$1 $2" = "-fsSL -o" ] &&
  [ "$4" = https://github.com/csnp/tls-analyzer/releases/download/v0.4.1/checksums.txt ] && cp "` + published + `" "$3"`,
				// An empty file is good Ruby, so ruby -c says "Syntax OK" to it too.
				"ruby": `[ "$1" = -c ] && [ -f "$2" ] && echo "Syntax OK"`,
			} {
				if err := os.WriteFile(filepath.Join(tools, tool), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// A paste goes on to the next line when one fails, so there is no -e here.
			cmd := exec.Command("bash", "--noprofile", "--norc", "-c", block)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "PATH="+tools+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if _, exited := err.(*exec.ExitError); err != nil && !exited {
				t.Fatalf("running bash: %v", err)
			}

			file := filepath.Join(work, "tlsanalyzer.rb")
			if !tt.renders {
				if strings.Contains(string(out), "Syntax OK") || strings.Contains(string(out), file) {
					t.Errorf("the block names a formula that was not rendered. It printed:\n%s", out)
				}
				return
			}
			if !strings.HasSuffix(string(out), "Syntax OK\n"+file+"\n") {
				t.Fatalf("the block does not end with Syntax OK and %s. It printed:\n%s", file, out)
			}
			rendered, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if string(rendered) != publishedFormula(t) {
				t.Errorf("the block does not render testdata/tlsanalyzer.rb. It renders:\n%s", rendered)
			}
		})
	}
}

// TestFormulaPairsEachURLWithItsArchiveDigest checks every url line of the
// formula: it sits in the on_<os> and on_<arch> blocks of the platform its
// archive was built for, it names that archive under the release's version,
// and the line after it carries the digest checksums.txt gives that archive.
// Homebrew installs whatever the url names on the platform whose block holds
// it, and refuses a download whose digest is not the formula's.
func TestFormulaPairsEachURLWithItsArchiveDigest(t *testing.T) {
	out, err := formula("0.4.1", []byte(publishedChecksums()))
	if err != nil {
		t.Fatalf("formula: %v", err)
	}

	wantDigest := map[string]string{
		"darwin-amd64": stubDigest("1"),
		"darwin-arm64": stubDigest("2"),
		"linux-amd64":  stubDigest("3"),
		"linux-arm64":  stubDigest("4"),
	}
	blockOS := map[string]string{"on_macos do": "darwin", "on_linux do": "linux"}
	blockArch := map[string]string{"on_arm do": "arm64", "on_intel do": "amd64"}
	urlLine := regexp.MustCompile(`^url "(.*)"$`)

	lines := strings.Split(string(out), "\n")
	var goos, goarch string
	urls := map[string]int{}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if v, ok := blockOS[line]; ok {
			goos, goarch = v, ""
			continue
		}
		if v, ok := blockArch[line]; ok {
			goarch = v
			continue
		}
		m := urlLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}

		platform := goos + "-" + goarch
		urls[platform]++
		want := "https://github.com/csnp/tls-analyzer/releases/download/v0.4.1/tlsanalyzer-" + platform + ".tar.gz"
		if m[1] != want {
			t.Errorf("formula line %d, in the block for %s: url %q, want %q", i+1, platform, m[1], want)
		}
		next := ""
		if i+1 < len(lines) {
			next = strings.TrimSpace(lines[i+1])
		}
		if wantLine := `sha256 "` + wantDigest[platform] + `"`; next != wantLine {
			t.Errorf("formula line %d, after the url for %s: %q, want %q", i+2, platform, next, wantLine)
		}
	}
	for platform := range wantDigest {
		if urls[platform] != 1 {
			t.Errorf("formula has %d url lines for %s, want 1", urls[platform], platform)
		}
	}
	if len(urls) != len(wantDigest) {
		t.Errorf("formula has url lines for %v, want one for each of %v", urls, archiveSuffixes)
	}
	if strings.Contains(string(out), stubDigest("5")) {
		t.Errorf("formula carries the digest of the Windows zip, which Homebrew cannot install:\n%s", out)
	}
}

// TestFormulaAcceptsTheTagAndBinaryModeNames covers two inputs a maintainer is
// likely to pass: the release tag, v0.4.1, as the version, and a checksums.txt
// written by sha256sum in binary mode, which puts "*" before each file name.
func TestFormulaAcceptsTheTagAndBinaryModeNames(t *testing.T) {
	binaryMode := strings.ReplaceAll(publishedChecksums(), "  tlsanalyzer-", " *tlsanalyzer-")
	out, err := formula("v0.4.1", []byte(binaryMode))
	if err != nil {
		t.Fatalf("formula: %v", err)
	}
	for _, want := range []string{
		"checksums.txt of release v0.4.1.",
		`url "https://github.com/csnp/tls-analyzer/releases/download/v0.4.1/tlsanalyzer-darwin-arm64.tar.gz"`,
		`sha256 "` + stubDigest("2") + `"`,
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("formula does not contain %q:\n%s", want, out)
		}
	}
}

// TestFormulaRefusesInputItCannotPairWithAnArchive checks that each kind of
// bad input gives an error and no formula, rather than a formula with an empty
// or misplaced sha256 line.
func TestFormulaRefusesInputItCannotPairWithAnArchive(t *testing.T) {
	published := publishedChecksums()
	tests := []struct {
		name      string
		version   string
		checksums string
		wantErr   string
	}{
		{
			name:      "an archive missing",
			version:   "0.4.1",
			checksums: strings.Replace(published, stubDigest("4")+"  tlsanalyzer-linux-arm64.tar.gz\n", "", 1),
			wantErr:   "checksums.txt has no digest for tlsanalyzer-linux-arm64.tar.gz",
		},
		{
			name:      "an empty file",
			version:   "0.4.1",
			checksums: "",
			wantErr: "checksums.txt has no digest for tlsanalyzer-darwin-arm64.tar.gz, " +
				"tlsanalyzer-darwin-amd64.tar.gz, tlsanalyzer-linux-arm64.tar.gz, tlsanalyzer-linux-amd64.tar.gz",
		},
		{
			name:      "a digest one digit short",
			version:   "0.4.1",
			checksums: stubDigest("6")[1:] + "  tlsanalyzer-darwin-amd64.tar.gz\n" + published,
			wantErr:   "checksums.txt line 1 is not a sha256 digest and a file name",
		},
		{
			name:      "an upper-case digest",
			version:   "0.4.1",
			checksums: published + strings.ToUpper(stubDigest("a")) + "  tlsanalyzer-darwin-amd64.tar.gz\n",
			wantErr:   "checksums.txt line 6 is not a sha256 digest and a file name",
		},
		{
			name:      "a digest without a file name",
			version:   "0.4.1",
			checksums: stubDigest("6") + "\n" + published,
			wantErr:   "checksums.txt line 1 is not a sha256 digest and a file name",
		},
		{
			name:      "an archive given two digests",
			version:   "0.4.1",
			checksums: published + stubDigest("6") + "  tlsanalyzer-darwin-arm64.tar.gz\n",
			wantErr:   "checksums.txt gives tlsanalyzer-darwin-arm64.tar.gz two different digests",
		},
		{
			name:      "a version without a patch number",
			version:   "0.4",
			checksums: published,
			wantErr:   `version "0.4" is not a release version such as 0.4.1`,
		},
		{
			name:      "a pre-release version",
			version:   "0.5.0-rc.1",
			checksums: published,
			wantErr:   `version "0.5.0-rc.1" is not a release version such as 0.4.1`,
		},
		{
			name:      "a word for a version",
			version:   "latest",
			checksums: published,
			wantErr:   `version "latest" is not a release version such as 0.4.1`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := formula(tt.version, []byte(tt.checksums))
			if err == nil {
				t.Fatalf("formula returned no error, and this formula:\n%s", out)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q, want it to contain %q", err, tt.wantErr)
			}
			if out != nil {
				t.Errorf("formula returned %d bytes along with its error", len(out))
			}
		})
	}
}

// TestArchivesAreTheOnesTheReleaseWorkflowPublishes ties the formula to the
// workflow that builds the archives it downloads. The formula names each
// archive by a matrix suffix of that workflow and installs the file
// tlsanalyzer from the top level of the archive, so renaming a suffix, the
// archive or the binary there breaks the formula, and this test says so before
// a release does.
func TestArchivesAreTheOnesTheReleaseWorkflowPublishes(t *testing.T) {
	path := filepath.Join("..", "..", ".github", "workflows", "release.yml")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading %s: %v", path, err)
	}
	workflow := string(body)

	suffixes := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*suffix:\s*(\S+)\s*$`).FindAllStringSubmatch(workflow, -1) {
		suffixes[m[1]] = true
	}
	for _, suffix := range archiveSuffixes {
		if !suffixes[suffix] {
			t.Errorf("%s builds no archive with the suffix %s, which the formula downloads", path, suffix)
		}
	}

	for _, needed := range []struct{ text, reason string }{
		{"tar -czvf tlsanalyzer-${{ matrix.suffix }}.tar.gz tlsanalyzer${{ matrix.ext }}",
			"downloads tlsanalyzer-<suffix>.tar.gz and installs the tlsanalyzer at its top level"},
		{`sha256sum "$(basename "$archive")"`, "takes the sha256 of each archive from checksums.txt"},
		{`VERSION="${GITHUB_REF_NAME#v}"`, "tests for a version without the v of the tag"},
		{"-X main.version=${VERSION}", "tests that tlsanalyzer version prints the release's version"},
	} {
		if !strings.Contains(workflow, needed.text) {
			t.Errorf("%s does not hold %q, and the formula %s: update packaging/brewformula to match", path, needed.text, needed.reason)
		}
	}
}
