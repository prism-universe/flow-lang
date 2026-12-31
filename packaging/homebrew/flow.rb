class Flow < Formula
  desc "Statically typed, contract-verified, capability-sandboxed language and bytecode VM"
  homepage "https://github.com/prism-universe/flow-lang"
  version "1.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.1.0/flow-v1.1.0-aarch64-apple-darwin.tar.gz"
      sha256 "4feee34f83e6a73b07eea696b5485818033438a7ab10fb29208a8c0cfe0e66e8"
    else
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.1.0/flow-v1.1.0-x86_64-apple-darwin.tar.gz"
      sha256 "78f93fddff4176e783726e22ab79e38dee94b222e65e6634bf319dbf89b59865"
    end
  end

  on_linux do
    url "https://github.com/prism-universe/flow-lang/releases/download/v1.1.0/flow-v1.1.0-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "2c744cdc0f76f503cb659ab0e350478e2360fc40af574f8d34d6051a4a9bb30d"
  end

  def install
    bin.install "flow"
  end

  test do
    assert_match "flow #{version}", shell_output("#{bin}/flow --version")
  end
end
