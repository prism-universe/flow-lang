class Flow < Formula
  desc "Statically typed, contract-verified, capability-sandboxed language and bytecode VM"
  homepage "https://github.com/prism-universe/flow-lang"
  version "1.0.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.0/flow-v1.0.0-aarch64-apple-darwin.tar.gz"
      sha256 "235dc83b0635b0c52b5a9aca0e0c764ae30f3f05df3ab4f2010e0acd778065ca"
    else
      url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.0/flow-v1.0.0-x86_64-apple-darwin.tar.gz"
      sha256 "0a5f375742d6815a52bc73633df70276d364cf1de2db3601933d4ce09d955138"
    end
  end

  on_linux do
    url "https://github.com/prism-universe/flow-lang/releases/download/v1.0.0/flow-v1.0.0-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "aec65dd329347ce81aa2dd76f8aecc90eda44c33102a34abede5232bf3824424"
  end

  def install
    bin.install "flow"
  end

  test do
    assert_match "flow #{version}", shell_output("#{bin}/flow --version")
  end
end
