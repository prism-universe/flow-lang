class Flow < Formula
  desc "Statically typed, contract-verified, capability-sandboxed language and bytecode VM"
  homepage "https://github.com/prism-universe/flow-lang"
  version "1.1.1"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.1.1/flow-v1.1.1-aarch64-apple-darwin.tar.gz"
      sha256 "2144896ce1ef5d09e16413d01f280dd1cdb7a0e5dd6d0ca60811e39e614e7762"
    else
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.1.1/flow-v1.1.1-x86_64-apple-darwin.tar.gz"
      sha256 "2526abf961e6f47454a72f6193c9a121f72875373b88b793d8c73af4289a4fc2"
    end
  end

  on_linux do
    url "https://github.com/prism-universe/flow-lang/releases/download/v1.1.1/flow-v1.1.1-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "b032caab175662dcacd8191885293016f8befb4c07d9c2e56314711fda014cd9"
  end

  def install
    bin.install "flow"
  end

  test do
    assert_match "flow #{version}", shell_output("#{bin}/flow --version")
  end
end
