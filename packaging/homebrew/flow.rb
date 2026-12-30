class Flow < Formula
  desc "Statically typed, contract-verified, capability-sandboxed language and bytecode VM"
  homepage "https://github.com/prism-universe/flow-lang"
  version "1.0.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.0/flow-v1.0.0-aarch64-apple-darwin.tar.gz"
      sha256 "UPDATE_FROM_SHA256SUMS_TXT_MAC_ARM64"
    else
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.0/flow-v1.0.0-x86_64-apple-darwin.tar.gz"
      sha256 "UPDATE_FROM_SHA256SUMS_TXT_MAC_X64"
    end
  end

  on_linux do
    url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.0/flow-v1.0.0-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "UPDATE_FROM_SHA256SUMS_TXT_LINUX_X64"
  end

  def install
    bin.install "flow"
  end

  test do
    assert_match "flow #{version}", shell_output("#{bin}/flow --version")
  end
end
