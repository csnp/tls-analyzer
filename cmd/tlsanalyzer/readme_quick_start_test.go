package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The README's quick start gives two blocks of commands that install the tool:
// one downloads the release binary, the other builds from source. These tests
// run the blocks with bash, which goes on after a line that fails, as a
// terminal does after a paste. Stand-ins for uname, curl, git and go take the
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

// onPath is what the README tells a reader to run when ~/.local/bin is not on
// PATH.
const onPath = `export PATH="$HOME/.local/bin:$PATH"`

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
	blocks := regexp.MustCompile("(?s)```bash\n(.*?)```").FindAllStringSubmatch(section, -1)
	if len(blocks) != 3 {
		t.Fatalf("the README's quick start has %d bash blocks, want 3: the download, the build and the first scan", len(blocks))
	}
	return blocks[0][1], blocks[1][1], blocks[2][1]
}

// releaseAssets returns the names .github/workflows/release.yml publishes: an
// archive per matrix suffix, a zip for Windows and a tar.gz for the others, as
// its "Create archive" step builds them, and checksums.txt.
func releaseAssets(t *testing.T) map[string]bool {
	t.Helper()
	assets := map[string]bool{"checksums.txt": true}
	workflow := repoFile(t, ".github", "workflows", "release.yml")
	for _, m := range regexp.MustCompile(`(?m)^\s*suffix:\s*(\S+)\s*$`).FindAllStringSubmatch(workflow, -1) {
		if strings.HasPrefix(m[1], "windows-") {
			assets["tlsanalyzer-"+m[1]+".zip"] = true
		} else {
			assets["tlsanalyzer-"+m[1]+".tar.gz"] = true
		}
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
		fmt.Fprintf(&checksums, "%x  %s\n", sha256.Sum256([]byte(body)), name)
	}
	writeText(t, filepath.Join(dir, "checksums.txt"), checksums.String(), 0o644)
	return dir
}

// paste runs commands on a machine of platform p that has none of the tools in
// missing. An older tlsanalyzer is in ~/.local/bin, which is not on PATH, and
// the folder holds the files an older release left there. It returns what the
// commands printed and the tlsanalyzer that is in ~/.local/bin after them.
func paste(t *testing.T, commands, release string, p platform, missing ...string) (printed, installed string) {
	t.Helper()
	home, folder, tools := t.TempDir(), t.TempDir(), t.TempDir()
	target := filepath.Join(home, ".local", "bin", "tlsanalyzer")
	writeText(t, target, program("older"), 0o755)
	older := madeUpRelease(t, "older")
	for _, name := range []string{"tlsanalyzer-" + p.suffix + ".tar.gz", "checksums.txt"} {
		body, err := os.ReadFile(filepath.Join(older, name))
		if err != nil {
			t.Fatal(err)
		}
		writeText(t, filepath.Join(folder, name), string(body), 0o644)
	}

	built := filepath.Join(tools, "built")
	writeText(t, built, program("built from source"), 0o755)
	stubs := map[string]string{
		"uname": `case "$1" in -s) echo ` + p.system + ` ;; -m) echo ` + p.machine + ` ;; esac`,
		"curl": `if [ "$#" != 2 ] || [ "$1" != -fsSLO ]; then
  echo "this curl takes -fsSLO and an address: -f stops at an error page, -L follows the redirect GitHub answers with, -O keeps the name" >&2
  exit 2
fi
name="${2##*/}"
# A file system may take tlsanalyzer-Darwin for tlsanalyzer-darwin. GitHub does not.
if [ "${2%/*}" != "https://github.com/csnp/tls-analyzer/releases/latest/download" ] || ! ls "` + release + `" | grep -qxF -e "$name"; then
  echo "curl: (22) The requested URL returned error: 404 for $2" >&2
  exit 22
fi
cp "` + release + `/$name" "$name"`,
		"git": `echo "git was run"; [ "$1" = clone ] && mkdir "$(basename "$2" .git)"`,
		"go": `echo "go was run"; [ "$*" = "build -o tlsanalyzer ./cmd/tlsanalyzer" ] &&
  [ "$(basename "$PWD")" = qramm-tls-analyzer ] && cp "` + built + `" tlsanalyzer`,
		"sudo": `echo "sudo was run"; exit 1`,
	}
	for _, tool := range missing {
		stubs[tool] = `echo "` + tool + `: command not found" >&2; exit 127`
	}
	for tool, script := range stubs {
		writeText(t, filepath.Join(tools, tool), "#!/bin/sh\n"+script+"\n", 0o755)
	}

	// A paste goes on to the next line when one fails, so there is no -e here.
	cmd := exec.Command("bash", "--noprofile", "--norc", "-c", commands)
	cmd.Dir = folder
	cmd.Env = []string{"HOME=" + home, "PATH=" + tools + string(os.PathListSeparator) + os.Getenv("PATH")}
	out, err := cmd.CombinedOutput()
	if _, exited := err.(*exec.ExitError); err != nil && !exited {
		t.Fatalf("running bash: %v", err)
	}
	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), string(body)
}

// The quick start used to open with git clone, go build and sudo mv, so a first
// scan needed Go 1.25+ and sudo. Its first block needs neither.
func TestQuickStartInstallsTheReleaseBinary(t *testing.T) {
	requireTools(t, "bash", "shasum")
	download, _, scan := quickStart(t)
	release := madeUpRelease(t, "released")
	for _, p := range platforms {
		t.Run(p.system+" "+p.machine, func(t *testing.T) {
			printed, _ := paste(t, onPath+"\n"+download+scan, release, p)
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

// TestQuickStartInstallsNothingUnchecked checks that the block changes and runs
// nothing in ~/.local/bin without an archive that checksums.txt vouches for.
// The files an older release left in the folder match each other, so a block
// that goes on after a failed download would install that release again.
func TestQuickStartInstallsNothingUnchecked(t *testing.T) {
	requireTools(t, "bash", "shasum")
	download, _, _ := quickStart(t)
	p := platforms[0]
	archive := "tlsanalyzer-" + p.suffix + ".tar.gz"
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
			body := "0000000000000000000000000000000000000000000000000000000000000000  another-file.tar.gz\n"
			writeText(t, filepath.Join(release, "checksums.txt"), body, 0o644)
		}, "no file was verified"},
		{"the release has no checksums.txt", remove("checksums.txt"), "404"},
		{"the release has no archive for this platform", remove(archive), "404"},
		{"nothing can be downloaded", remove(archive, "checksums.txt"), "404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			release := madeUpRelease(t, "released")
			tt.spoil(t, release)
			printed, installed := paste(t, onPath+"\n"+download, release, p)
			if !strings.Contains(printed, tt.prints) {
				t.Errorf("the block does not print %q. It printed:\n%s", tt.prints, printed)
			}
			if installed != program("older") || strings.Contains(printed, "tlsanalyzer version") {
				t.Errorf("the block went on. It printed:\n%s\n~/.local/bin/tlsanalyzer is now:\n%s", printed, installed)
			}
		})
	}
}

// TestQuickStartWorksAsItsNotesSay follows what the README tells a reader whose
// machine has no shasum, and one who has no ~/.local/bin on PATH.
func TestQuickStartWorksAsItsNotesSay(t *testing.T) {
	requireTools(t, "bash", "shasum", "sha256sum")
	const (
		check = "shasum -a 256 -c --ignore-missing checksums.txt"
		other = "sha256sum -c --ignore-missing checksums.txt"
	)
	readme := repoFile(t, "README.md")
	for _, note := range []string{
		"On Linux without `shasum`, `" + other + "` is the same check.",
		"add `~/.local/bin` to your `PATH` with `" + onPath + "`",
	} {
		if !strings.Contains(readme, note) {
			t.Errorf("the README does not say: %s", note)
		}
	}

	download, _, _ := quickStart(t)
	release := madeUpRelease(t, "released")
	p := platforms[3]
	want := "released " + p.suffix + ": tlsanalyzer version\n"
	if printed, _ := paste(t, download+onPath+"\ntlsanalyzer version", release, p); !strings.HasSuffix(printed, want) {
		t.Errorf("with ~/.local/bin put on PATH after the block, tlsanalyzer version does not print %q:\n%s", want, printed)
	}
	if !strings.Contains(download, check) {
		t.Fatalf("the block does not run %s:\n%s", check, download)
	}
	block := onPath + "\n" + strings.Replace(download, check, other, 1)
	if printed, _ := paste(t, block, release, p, "shasum"); !strings.HasSuffix(printed, want) {
		t.Errorf("with sha256sum in place of shasum, the block does not end with %q:\n%s", want, printed)
	}
}

// Both ways to install put the tool in the same place, so every command in the
// README can call it by its name.
func TestQuickStartBuildsFromSourceWithoutSudo(t *testing.T) {
	requireTools(t, "bash")
	_, build, scan := quickStart(t)
	printed, _ := paste(t, onPath+"\n"+build+scan, madeUpRelease(t, "released"), platforms[0])
	if want := "built from source: tlsanalyzer version\nbuilt from source: tlsanalyzer yourdomain.com\n"; !strings.HasSuffix(printed, want) {
		t.Errorf("the build and the first scan do not end with the lines\n%s\nThey printed:\n%s", want, printed)
	}
	if strings.Contains(printed, "sudo was run") {
		t.Errorf("the build from source needs sudo. It printed:\n%s", printed)
	}
	if strings.Contains(repoFile(t, "README.md"), "./tlsanalyzer ") {
		t.Error("the README calls ./tlsanalyzer, which is not in the folder the quick start ends in")
	}
}

// TestInstallPageNamesEachArchive keeps docs/install.md to the archives the
// release workflow publishes, and to all of them.
func TestInstallPageNamesEachArchive(t *testing.T) {
	page := repoFile(t, "docs", "install.md")
	published := releaseAssets(t)
	for _, name := range regexp.MustCompile(`tlsanalyzer-[a-z0-9-]+\.(?:tar\.gz|zip)`).FindAllString(page, -1) {
		if !published[name] {
			t.Errorf("docs/install.md names %s, which the release workflow does not publish", name)
		}
	}
	for name := range published {
		if !strings.Contains(page, "`"+name+"`") {
			t.Errorf("docs/install.md does not name %s, which the release workflow publishes", name)
		}
	}
}
