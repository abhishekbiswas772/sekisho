# Homebrew formula for a tap. .github/scripts/update-formula.sh writes the version and the checksums of a release.
class Sekisho < Formula
  desc "Local checks and guardrails against prompt injection in AI agents"
  homepage "https://github.com/abhishekbiswas772/sekisho"
  version "0.4.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.4.0/sekisho-v0.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "200302d5f4390c914db543a37357e65d0e76d690e68916e0af2d0ac88ab212b4"
    end
    on_intel do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.4.0/sekisho-v0.4.0-x86_64-apple-darwin.tar.gz"
      sha256 "c060d0372459acb912f6e2ad757b00befb010d9827c2e4cf0b0d6fa080f7ccff"
    end
  end
  on_linux do
    on_arm do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.4.0/sekisho-v0.4.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "d8f064ecbdf1d2452e25414dce57598008c8e6e4a693a921087c86e82bf05a52"
    end
    on_intel do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.4.0/sekisho-v0.4.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "8d78233ea36ab08fcd2b5af22c6db4d7c712390ff132a85c2117a44b4e6f4cbb"
    end
  end

  def install
    bin.install "sekisho"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/sekisho --version")
  end
end
