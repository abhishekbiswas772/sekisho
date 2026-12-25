# Homebrew formula for a tap. .github/scripts/update-formula.sh writes the version and the checksums of a release.
class Sekisho < Formula
  desc "Local checks and guardrails against prompt injection in AI agents"
  homepage "https://github.com/abhishekbiswas772/sekisho"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.3.0/sekisho-v0.3.0-aarch64-apple-darwin.tar.gz"
      sha256 "ae3980c25bf3885662fa8d863bfacfcfea2b1f3f9e96dc9291f15d70fb52773a"
    end
    on_intel do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.3.0/sekisho-v0.3.0-x86_64-apple-darwin.tar.gz"
      sha256 "356233fb318dedb92943d4599399f31cfe5d5da284358707452d6e53161ba9d7"
    end
  end
  on_linux do
    on_arm do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.3.0/sekisho-v0.3.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "e4f14c220ec02439133e5b8ab96595608ec592cb2a890b569028a8fb8d0c7ae3"
    end
    on_intel do
      url "https://github.com/abhishekbiswas772/sekisho/releases/download/v0.3.0/sekisho-v0.3.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "dd0af9a147e1096fd198d3363fedd4545289021f1cdc0ce6fb64fd776ab67429"
    end
  end

  def install
    bin.install "sekisho"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/sekisho --version")
  end
end
