# Rendered by packaging/brewformula in github.com/csnp/tls-analyzer from the
# checksums.txt of release v0.4.1. For a new release, render it again instead of
# editing it by hand.
class Tlsanalyzer < Formula
  desc "TLS security assessment with post-quantum readiness checks"
  homepage "https://github.com/csnp/tls-analyzer"
  # Homebrew before 6.0.14 reads a wrong version from the file names below.
  version "0.4.1"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/csnp/tls-analyzer/releases/download/v0.4.1/tlsanalyzer-darwin-arm64.tar.gz"
      sha256 "2222222222222222222222222222222222222222222222222222222222222222"
    end
    on_intel do
      url "https://github.com/csnp/tls-analyzer/releases/download/v0.4.1/tlsanalyzer-darwin-amd64.tar.gz"
      sha256 "1111111111111111111111111111111111111111111111111111111111111111"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/csnp/tls-analyzer/releases/download/v0.4.1/tlsanalyzer-linux-arm64.tar.gz"
      sha256 "4444444444444444444444444444444444444444444444444444444444444444"
    end
    on_intel do
      url "https://github.com/csnp/tls-analyzer/releases/download/v0.4.1/tlsanalyzer-linux-amd64.tar.gz"
      sha256 "3333333333333333333333333333333333333333333333333333333333333333"
    end
  end

  def install
    bin.install "tlsanalyzer"
  end

  test do
    assert_match "qramm-tls-analyzer #{version}", shell_output("#{bin}/tlsanalyzer version")
  end
end
