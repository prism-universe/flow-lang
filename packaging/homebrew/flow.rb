class Flow < Formula
  desc "Statically typed, contract-verified, capability-sandboxed language and bytecode VM"
  homepage "https://github.com/prism-universe/flow-lang"
  version "1.0.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.1/flow-v1.0.1-aarch64-apple-darwin.tar.gz"
      sha256 "8ae5398004d2e1d023b5355f68036254351f7134e93bce7e917401b2c308e45e"
    else
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.1/flow-v1.0.1-x86_64-apple-darwin.tar.gz"
      sha256 "8ffa334a4269d8bfa41ee8f71b218dc864dc75ab1186dcf5622cc746eb4f0f26"
    end
  end

  on_linux do
    url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.1/flow-v1.0.1-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "23383f435aed6b1a4173aeddb430ac4bdba2ad384837130ddace9d0541fec2ba"
  end

  def install
    bin.install "flow"
  end

  test do
    assert_match "flow #{version}", shell_output("#{bin}/flow --version")
  end
end
