package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

// The README's quick start gives two blocks of commands that install the tool:
// one downloads the release binary, the other builds from source. These tests
// run the blocks with bash. Stand-ins for uname, curl, git and go take the
// place of the machine, the network and the build. curl serves a made-up
// release of the archives the release workflow builds.

// platform is one the release workflow builds a tar.gz for: what uname prints
// there, and the suffix in the archive's name.
type platform struct{ system, machine, suffix string }

var platforms = []platform{
	{"Darwin", "arm64", "darwin-arm64"},
	{"Darwin", "x86_64", "darwin-amd64"},
	{"Linux", "aarch64", "linux-arm64"},
	{"Linux", "x86_64", "linux-amd64"},
}

// computer is where a reader pastes a block. One that had the tool before holds
// it three times: in ~/.local/bin, in another folder on PATH, and in the folder
// of the paste, beside the files of the release it came from.
type computer struct {
	platform
	hadIt   bool
	lacking []string // tools that are not on it
}

// What the older ones say, by where they are.
const (
	olderInstalled = "older, in ~/.local/bin"
	olderOnPath    = "older, elsewhere on PATH"
	olderUnpacked  = "older, unpacked"
)

// latest is where the files of the newest release are.
const latest = "https://github.com/csnp/tls-analyzer/releases/latest/download/"

// onPath is what the README tells a reader to run when ~/.local/bin is not
// first on PATH.
const onPath = `export PATH="$HOME/.local/bin:$PATH"`

var bashBlock = regexp.MustCompile("(?s)```bash\n(.*?)```")

func repoFile(t *testing.T, name ...string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(append([]string{"..", ".."}, name...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func writeText(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func requireTools(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not on PATH", tool)
		}
	}
}

// quickStart returns the bash blocks of the README's quick start: the download,
// the build from source and the first scan.
func quickStart(t *testing.T) (download, build, scan string) {
	t.Helper()
	_, section, _ := strings.Cut(repoFile(t, "README.md"), "\n## Quick Start\n")
	section, _, _ = strings.Cut(section, "\n## ")
	blocks := bashBlock.FindAllStringSubmatch(section, -1)
	if len(blocks) != 3 {
		t.Fatalf("the README's quick start has %d bash blocks, want 3: the download, the build and the first scan", len(blocks))
	}
	return blocks[0][1], blocks[1][1], blocks[2][1]
}

// goMod returns the module path and the Go version that go.mod declares.
func goMod(t *testing.T) (module, version string) {
	t.Helper()
	m := regexp.MustCompile(`(?s)\Amodule (\S+)\n.*?\ngo (\S+)\n`).FindStringSubmatch(repoFile(t, "go.mod"))
	if m == nil {
		t.Fatal("go.mod does not start with its module path and then declare a Go version")
	}
	return m[1], m[2]
}

// releaseAssets returns the names .github/workflows/release.yml publishes: the
// archive its "Create archive" step writes for each matrix suffix, a zip for
// Windows and a tar.gz for the others, and checksums.txt.
func releaseAssets(t *testing.T) map[string]bool {
	t.Helper()
	workflow := repoFile(t, ".github", "workflows", "release.yml")
	const suffix = "${{ matrix.suffix }}"
	written := func(command string) string {
		m := regexp.MustCompile(`(?m)^\s*` + command + ` (\S+` + regexp.QuoteMeta(suffix) + `\S+) `).FindStringSubmatch(workflow)
		if m == nil {
			t.Fatalf("release.yml does not run %s with a file name that holds %s", command, suffix)
		}
		return m[1]
	}
	zipped, tarred := written("zip"), written("tar -czvf")

	assets := map[string]bool{"checksums.txt": true}
	for _, m := range regexp.MustCompile(`(?m)^\s*suffix:\s*(\S+)\s*$`).FindAllStringSubmatch(workflow, -1) {
		name := tarred
		if strings.HasPrefix(m[1], "windows-") {
			name = zipped
		}
		assets[strings.Replace(name, suffix, m[1], 1)] = true
	}
	if len(assets) == 1 {
		t.Fatal("release.yml has no matrix suffix lines to name its archives by")
	}
	return assets
}

// program is a stand-in for the tlsanalyzer binary. It says which one it is and
// what it was run with.
func program(which string) string {
	return "#!/bin/sh\necho \"" + which + ": tlsanalyzer $*\"\n"
}

// packed returns a tar.gz with text as its one file, tlsanalyzer.
func packed(t *testing.T, text string) string {
	t.Helper()
	var body bytes.Buffer
	zipped := gzip.NewWriter(&body)
	archive := tar.NewWriter(zipped)
	if err := archive.WriteHeader(&tar.Header{Name: "tlsanalyzer", Mode: 0o755, Size: int64(len(text))}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return body.String()
}

// checksumLine is the line of a checksums.txt for a file.
func checksumLine(name, body string) string {
	return fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(body)), name)
}

// madeUpRelease returns a folder with the files of a release. The program in
// each archive says which release it is from and for what platform.
func madeUpRelease(t *testing.T, which string) string {
	t.Helper()
	dir := t.TempDir()
	var checksums strings.Builder
	for name := range releaseAssets(t) {
		if name == "checksums.txt" {
			continue
		}
		body := "the Windows archive\n"
		if suffix, ok := strings.CutSuffix(strings.TrimPrefix(name, "tlsanalyzer-"), ".tar.gz"); ok {
			body = packed(t, program(which+" "+suffix))
		}
		writeText(t, filepath.Join(dir, name), body, 0o644)
		checksums.WriteString(checksumLine(name, body))
	}
	writeText(t, filepath.Join(dir, "checksums.txt"), checksums.String(), 0o644)
	return dir
}

// paste runs commands on c, where ~/.local/bin is not on PATH. It returns what
// they printed and the tlsanalyzer that is in ~/.local/bin after them, or
// nothing when there is none.
func paste(t *testing.T, commands, release string, c computer) (printed, installed string) {
	t.Helper()
	home, folder, tools, elsewhere := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	target := filepath.Join(home, ".local", "bin", "tlsanalyzer")
	if c.hadIt {
		writeText(t, target, program(olderInstalled), 0o755)
		writeText(t, filepath.Join(elsewhere, "tlsanalyzer"), program(olderOnPath), 0o755)
		writeText(t, filepath.Join(folder, "tlsanalyzer"), program(olderUnpacked), 0o755)
		older := madeUpRelease(t, "older")
		for _, name := range []string{"tlsanalyzer-" + c.suffix + ".tar.gz", "checksums.txt"} {
			body, err := os.ReadFile(filepath.Join(older, name))
			if err != nil {
				t.Fatal(err)
			}
			writeText(t, filepath.Join(folder, name), string(body), 0o644)
		}
	}

	built := filepath.Join(tools, "built")
	writeText(t, built, program("built from source"), 0o755)
	module, _ := goMod(t)
	stubs := map[string]string{
		"uname": `case "$1" in -s) echo ` + c.system + ` ;; -m) echo ` + c.machine + ` ;; esac`,
		"curl": `if [ "$#" != 2 ] || [ "$1" != -fsSLO ]; then
  echo "this curl takes -fsSLO and an address: -f stops at an error page, -L follows the redirect GitHub answers with, -O keeps the name" >&2
  exit 2
fi
name="${2##*/}"
# A file system may take tlsanalyzer-Darwin for tlsanalyzer-darwin. GitHub does not.
if [ "${2%/*}/" != "` + latest + `" ] || ! ls "` + release + `" | grep -qxF -e "$name"; then
  echo "curl: (22) The requested URL returned error: 404 for $2" >&2
  exit 22
fi
cp "` + release + `/$name" "$name"`,
		"git": `echo "git was run"; [ "$*" = "clone https://` + module + `.git" ] && mkdir "$(basename "$2" .git)"`,
		"go": `echo "go was run"; [ "$*" = "build -o tlsanalyzer ./cmd/tlsanalyzer" ] &&
  [ "$(basename "$PWD")" = qramm-tls-analyzer ] && cp "` + built + `" tlsanalyzer`,
		"sudo": `echo "sudo was run"; exit 1`,
	}
	for _, tool := range c.lacking {
		stubs[tool] = `echo "` + tool + `: command not found" >&2; exit 127`
	}
	for tool, script := range stubs {
		writeText(t, filepath.Join(tools, tool), "#!/bin/sh\n"+script+"\n", 0o755)
	}

	// A paste goes on to the next command when one fails, so there is no -e here.
	cmd := exec.Command("bash", "--noprofile", "--norc", "-c", commands)
	cmd.Dir = folder
	path := strings.Join([]string{tools, elsewhere, os.Getenv("PATH")}, string(os.PathListSeparator))
	cmd.Env = []string{"HOME=" + home, "PATH=" + path}
	out, err := cmd.CombinedOutput()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		t.Fatalf("running bash: %v", err)
	}
	body, err := os.ReadFile(target)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(out), string(body)
}

// requireStopped checks that a block, run where the tool was before, installed
// nothing and ran no tlsanalyzer.
func requireStopped(t *testing.T, printed, installed string) {
	t.Helper()
	if installed != program(olderInstalled) || strings.Contains(printed, "tlsanalyzer version") {
		t.Errorf("the block went on. It printed:\n%s\n~/.local/bin/tlsanalyzer is now:\n%s", printed, installed)
	}
}

// The quick start used to open with git clone, go build and sudo mv, so a first
// scan needed Go 1.25+ and sudo. Its first block needs neither.
func TestQuickStartInstallsTheReleaseBinary(t *testing.T) {
	requireTools(t, "bash", "shasum")
	download, _, scan := quickStart(t)
	release := madeUpRelease(t, "released")
	for _, p := range platforms {
		for _, hadIt := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s %s, had it before %v", p.system, p.machine, hadIt), func(t *testing.T) {
				printed, _ := paste(t, download+onPath+"\n"+scan, release, computer{platform: p, hadIt: hadIt})
				which := "released " + p.suffix
				if want := which + ": tlsanalyzer version\n" + which + ": tlsanalyzer yourdomain.com\n"; !strings.HasSuffix(printed, want) {
					t.Errorf("the download and the first scan do not end with the lines\n%s\nThey printed:\n%s", want, printed)
				}
				if strings.Contains(printed, " was run") {
					t.Errorf("the download needs git, go or sudo. It printed:\n%s", printed)
				}
			})
		}
	}
}

// TestQuickStartInstallsNothingUnchecked checks that the download block stops
// without an archive that checksums.txt vouches for, and at one that it cannot
// unpack. The files an older release left in the folder match each other, and
// its program is there too, so a block that goes on installs one of those.
func TestQuickStartInstallsNothingUnchecked(t *testing.T) {
	requireTools(t, "bash", "shasum")
	download, _, _ := quickStart(t)
	c := computer{platform: platforms[0], hadIt: true}
	archive := "tlsanalyzer-" + c.suffix + ".tar.gz"
	remove := func(names ...string) func(*testing.T, string) {
		return func(t *testing.T, release string) {
			for _, name := range names {
				if err := os.Remove(filepath.Join(release, name)); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	tests := []struct {
		name   string
		spoil  func(t *testing.T, release string)
		prints string
	}{
		{"the archive is not the one checksums.txt lists", func(t *testing.T, release string) {
			writeText(t, filepath.Join(release, archive), packed(t, program("altered")), 0o644)
		}, archive + ": FAILED"},
		{"checksums.txt does not list the archive", func(t *testing.T, release string) {
			writeText(t, filepath.Join(release, "checksums.txt"), checksumLine("another-file.tar.gz", "another file"), 0o644)
		}, "no file was verified"},
		{"the archive cannot be unpacked", func(t *testing.T, release string) {
			writeText(t, filepath.Join(release, archive), "not an archive", 0o644)
			writeText(t, filepath.Join(release, "checksums.txt"), checksumLine(archive, "not an archive"), 0o644)
		}, archive + ": OK"},
		{"the release has no checksums.txt", remove("checksums.txt"), "404"},
		{"the release has no archive for this platform", remove(archive), "404"},
		{"nothing can be downloaded", remove(archive, "checksums.txt"), "404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			release := madeUpRelease(t, "released")
			tt.spoil(t, release)
			printed, installed := paste(t, download, release, c)
			if !strings.Contains(printed, tt.prints) {
				t.Errorf("the block does not print %q. It printed:\n%s", tt.prints, printed)
			}
			requireStopped(t, printed, installed)
		})
	}
}

// TestQuickStartWorksAsItsNotesSay follows what the README tells a reader whose
// machine has no shasum, and one for whom tlsanalyzer is another version. The
// earlier README put the program in /usr/local/bin, which is on PATH.
func TestQuickStartWorksAsItsNotesSay(t *testing.T) {
	requireTools(t, "bash", "shasum", "sha256sum")
	const check, other = "shasum -a 256 -c", "sha256sum -c"
	readme := repoFile(t, "README.md")
	for _, note := range []string{
		"On Linux without `shasum`, write `" + other + "` instead of `" + check + "`.",
		"If `tlsanalyzer version` on its own answers `command not found` or another version, " +
			"put `~/.local/bin` first on your `PATH` with `" + onPath + "`. That lasts until you close the terminal. " +
			"To keep it, add the line to `~/.zshrc` on a Mac or to `~/.bashrc` on Linux.",
	} {
		if !strings.Contains(readme, note) {
			t.Errorf("the README does not say: %s", note)
		}
	}

	download, _, _ := quickStart(t)
	release := madeUpRelease(t, "released")
	c := computer{platform: platforms[3], hadIt: true}
	released := "released " + c.suffix + ": tlsanalyzer version\n"
	printed, _ := paste(t, download+"tlsanalyzer version\n"+onPath+"\ntlsanalyzer version", release, c)
	if want := released + olderOnPath + ": tlsanalyzer version\n" + released; !strings.HasSuffix(printed, want) {
		t.Errorf("the block, tlsanalyzer version, the line for PATH and tlsanalyzer version again do not end with\n%s\nThey printed:\n%s",
			want, printed)
	}

	block := strings.Replace(download, check+" ", other+" ", 1)
	if block == download {
		t.Fatalf("the block does not run %s:\n%s", check, download)
	}
	c.lacking = []string{"shasum"}
	if printed, _ := paste(t, block, release, c); !strings.HasSuffix(printed, released) {
		t.Errorf("with %s in place of %s, the block does not end with %q:\n%s", other, check, released, printed)
	}
}

// Both ways to install put the tool in the same place, so every command in the
// README can call it by its name.
func TestQuickStartBuildsFromSourceWithoutSudo(t *testing.T) {
	requireTools(t, "bash")
	_, build, scan := quickStart(t)
	for _, hadIt := range []bool{false, true} {
		t.Run(fmt.Sprintf("had it before %v", hadIt), func(t *testing.T) {
			c := computer{platform: platforms[0], hadIt: hadIt}
			printed, _ := paste(t, build+onPath+"\n"+scan, madeUpRelease(t, "released"), c)
			if want := "built from source: tlsanalyzer version\nbuilt from source: tlsanalyzer yourdomain.com\n"; !strings.HasSuffix(printed, want) {
				t.Errorf("the build and the first scan do not end with the lines\n%s\nThey printed:\n%s", want, printed)
			}
			if strings.Contains(printed, "sudo was run") {
				t.Errorf("the build from source needs sudo. It printed:\n%s", printed)
			}
		})
	}
	if strings.Contains(repoFile(t, "README.md"), "./tlsanalyzer ") {
		t.Error("the README calls ./tlsanalyzer, which is not in the folder the quick start ends in")
	}
}

// TestQuickStartInstallsNothingItDidNotBuild checks that the source block stops
// at the step that fails. A folder from an earlier clone holds older source,
// and may hold the program that was built from it.
func TestQuickStartInstallsNothingItDidNotBuild(t *testing.T) {
	requireTools(t, "bash")
	_, build, _ := quickStart(t)
	const earlierClone = "mkdir qramm-tls-analyzer && cp tlsanalyzer qramm-tls-analyzer/\n"
	for _, tt := range []struct {
		name, before string
		lacking      []string
		prints       string
	}{
		{"an earlier clone is there", earlierClone, nil, "File exists"},
		{"there is no git", "", []string{"git"}, "git: command not found"},
		{"there is no Go", "", []string{"go"}, "go: command not found"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := computer{platform: platforms[0], hadIt: true, lacking: tt.lacking}
			printed, installed := paste(t, tt.before+build, madeUpRelease(t, "released"), c)
			if !strings.Contains(printed, tt.prints) {
				t.Errorf("the block does not print %q. It printed:\n%s", tt.prints, printed)
			}
			requireStopped(t, printed, installed)
		})
	}
}

// A first try that stops at the build leaves the clone behind, so one from a new
// terminal stops at git. The README says what to do then.
func TestQuickStartBuildsAfterATryThatFailed(t *testing.T) {
	requireTools(t, "bash")
	const note = "If git says that `qramm-tls-analyzer` already exists, delete that folder and paste the block again."
	if !strings.Contains(repoFile(t, "README.md"), note) {
		t.Errorf("the README does not say: %s", note)
	}
	_, build, _ := quickStart(t)
	c := computer{platform: platforms[0], hadIt: true}
	printed, _ := paste(t, "mkdir qramm-tls-analyzer\n"+build+"rm -r qramm-tls-analyzer\n"+build, madeUpRelease(t, "released"), c)
	if want := "built from source: tlsanalyzer version\n"; !strings.HasSuffix(printed, want) {
		t.Errorf("without the folder of the first try, the block does not end with %q. It printed:\n%s", want, printed)
	}
}

// TestReadmeCommandsRun gives the program each line of the README's bash blocks
// that starts with tlsanalyzer. A listener on this machine stands in for the
// server, so a scan that reaches it has had its flags, its policy and its files
// accepted.
func TestReadmeCommandsRun(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	var reached atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			_ = conn.Close()
		}
	}()
	server := listener.Addr().String()

	readme := repoFile(t, "README.md")
	t.Chdir(t.TempDir())
	writeText(t, "targets.txt", server+"\n", 0o644)
	scans := 0
	for _, block := range bashBlock.FindAllStringSubmatch(readme, -1) {
		for _, line := range strings.Split(block[1], "\n") {
			command, ok := strings.CutPrefix(line, "tlsanalyzer ")
			if !ok {
				continue
			}
			command, file, _ := strings.Cut(command, " > ")
			args := strings.Fields(command)
			scan := args[0] == "--targets"
			if strings.Contains(args[0], ".") { // a host name or an address
				scan, args[0] = true, server
			}

			reached.Store(0)
			run := executeCLI(t, args...)
			switch {
			case scan && reached.Load() == 0:
				t.Errorf("%s: the scan does not reach its target: %v", line, run.err)
			case !scan && run.err != nil:
				t.Errorf("%s: %v", line, run.err)
			}
			if scan {
				scans++
			}
			if file != "" {
				writeText(t, file, run.stdout, 0o644)
			}
		}
	}
	if scans == 0 {
		t.Error("the README shows no scan")
	}
}

func TestReadmeAsksForTheGoVersionOfGoMod(t *testing.T) {
	_, version := goMod(t)
	if want := "Requires Go " + version + "+ "; !strings.Contains(repoFile(t, "README.md"), want) {
		t.Errorf("the README does not say %q, the version go.mod declares", want)
	}
}

// zsh, the shell of a Mac's terminal, does not take # for a comment in what is
// typed or pasted. It gives the words behind it to the command on that line,
// which refuses them. A line that starts with # it runs as a command that is
// not there, so a comment has a line of its own, without a character that would
// do more there.
func TestReadmeCommentsStayAwayFromCommands(t *testing.T) {
	alone := regexp.MustCompile(`^# [A-Za-z0-9 ,.:/-]+$`)
	for _, block := range bashBlock.FindAllStringSubmatch(repoFile(t, "README.md"), -1) {
		for _, line := range strings.Split(block[1], "\n") {
			if strings.Contains(line, "#") && !alone.MatchString(line) {
				t.Errorf("zsh does not skip the comment in this line of the README: %s", line)
			}
		}
	}
}

// TestDocsNameTheFilesOfARelease keeps the README and docs/install.md to the
// archives the release workflow publishes and the address they are at, and has
// docs/install.md name them all.
func TestDocsNameTheFilesOfARelease(t *testing.T) {
	published := releaseAssets(t)
	name := regexp.MustCompile(`tlsanalyzer[-_][a-z0-9_-]+\.(?:tar\.gz|zip)`)
	address := regexp.MustCompile(`https://github\.com/\S+/download/`)
	page := repoFile(t, "docs", "install.md")
	for document, text := range map[string]string{"README.md": repoFile(t, "README.md"), "docs/install.md": page} {
		for _, found := range name.FindAllString(text, -1) {
			if !published[found] {
				t.Errorf("%s names %s, which the release workflow does not publish", document, found)
			}
		}
		for _, found := range address.FindAllString(text, -1) {
			if found != latest {
				t.Errorf("%s downloads from %s, but the newest release is at %s", document, found, latest)
			}
		}
	}
	for name := range published {
		if !strings.Contains(page, "`"+name+"`") {
			t.Errorf("docs/install.md does not name %s, which the release workflow publishes", name)
		}
	}
}

// TestDocsLinkToPagesThatAreThere follows the links from the README and
// docs/install.md to other files of the repository.
func TestDocsLinkToPagesThatAreThere(t *testing.T) {
	link := regexp.MustCompile(`\]\(([^)\s]+)\)|href="([^"]+)"`)
	for _, document := range []string{"README.md", "docs/install.md"} {
		for _, m := range link.FindAllStringSubmatch(repoFile(t, document), -1) {
			target, _, _ := strings.Cut(m[1]+m[2], "#")
			if target == "" || strings.Contains(target, ":") {
				continue // a heading of the same page, or another site
			}
			if _, err := os.Stat(filepath.Join("..", "..", filepath.Dir(document), target)); err != nil {
				t.Errorf("%s links to %s: %v", document, target, err)
			}
		}
	}
}
