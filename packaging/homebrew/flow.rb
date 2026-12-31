class Flow < Formula
  desc "Statically typed, contract-verified, capability-sandboxed language and bytecode VM"
  homepage "https://github.com/prism-universe/flow-lang"
  version "1.2.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.2.0/flow-v1.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "573a75cc797a616321d7117b4911c8166909209c04cbd902e4786e990bea498d"
    else
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.2.0/flow-v1.2.0-x86_64-apple-darwin.tar.gz"
      sha256 "947b5fcae8f37f68172354479d20a2dedfb06a3ff8270058f0d6099b558bb4b1"
    end
  end

  on_linux do
    url "https://github.com/prism-universe/flow-lang/releases/download/v1.2.0/flow-v1.2.0-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "cc626d75fa8c783ec3e63a6d90828125216308e0f7d96b57457d8ceec18d9d59"
  end

  def install
    bin.install "flow"
  end

  test do
    assert_match "flow #{version}", shell_output("#{bin}/flow --version")
  end
end
