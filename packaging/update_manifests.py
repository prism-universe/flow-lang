"""Regenerates packaging/{scoop,homebrew,winget} manifests with exact SHA-256 hashes from a GitHub Release."""

import json
import sys
import urllib.request

REPO = "prism-universe/flow-lang"


def fetch_sums(tag: str) -> dict:
    url = f"https://github.com/{REPO}/releases/download/{tag}/SHA256SUMS.txt"
    text = urllib.request.urlopen(url, timeout=15).read().decode("utf-8")
    sums = {}
    for line in text.splitlines():
        parts = line.strip().split()
        if len(parts) == 2:
            sums[parts[1]] = parts[0].lower()
    return sums


def write_utf8(path: str, content: str):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)


def main():
    tag = sys.argv[1] if len(sys.argv) > 1 else "v1.0.1"
    ver = tag.lstrip("v")
    sums = fetch_sums(tag)
    win = sums[f"flow-{tag}-x86_64-pc-windows-msvc.zip"]
    lin = sums[f"flow-{tag}-x86_64-unknown-linux-gnu.tar.gz"]
    mac_arm = sums[f"flow-{tag}-aarch64-apple-darwin.tar.gz"]
    mac_x64 = sums[f"flow-{tag}-x86_64-apple-darwin.tar.gz"]
    base = f"https://github.com/{REPO}/releases/download/{tag}"

    scoop = {
        "version": ver,
        "description": "Flow — statically typed, contract-verified, capability-sandboxed language and bytecode VM",
        "homepage": f"https://github.com/{REPO}",
        "license": "Apache-2.0",
        "architecture": {
            "64bit": {
                "url": f"{base}/flow-{tag}-x86_64-pc-windows-msvc.zip",
                "hash": win,
            }
        },
        "bin": "flow.exe",
        "checkver": "github",
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": f"https://github.com/{REPO}/releases/download/v$version/flow-v$version-x86_64-pc-windows-msvc.zip"
                }
            }
        },
    }
    write_utf8("packaging/scoop/flow.json", json.dumps(scoop, indent=2, ensure_ascii=False) + "\n")

    brew = f"""class Flow < Formula
  desc "Statically typed, contract-verified, capability-sandboxed language and bytecode VM"
  homepage "https://github.com/{REPO}"
  version "{ver}"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "{base}/flow-{tag}-aarch64-apple-darwin.tar.gz"
      sha256 "{mac_arm}"
    else
      url "{base}/flow-{tag}-x86_64-apple-darwin.tar.gz"
      sha256 "{mac_x64}"
    end
  end

  on_linux do
    url "{base}/flow-{tag}-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "{lin}"
  end

  def install
    bin.install "flow"
  end

  test do
    assert_match "flow #{{version}}", shell_output("#{{bin}}/flow --version")
  end
end
"""
    write_utf8("packaging/homebrew/flow.rb", brew)

    winget = f"""PackageIdentifier: prism-universe.flow-lang
PackageVersion: {ver}
PackageLocale: en-US
Publisher: Mayukh Mukherjee
PublisherUrl: https://github.com/prism-universe
PackageName: Flow
PackageUrl: https://github.com/{REPO}
License: Apache-2.0
LicenseUrl: https://github.com/{REPO}/blob/main/LICENSE
ShortDescription: Statically typed, contract-verified, capability-sandboxed language and bytecode VM.
Installers:
  - Architecture: x64
    InstallerType: zip
    NestedInstallerType: portable
    NestedInstallerFiles:
      - RelativeFilePath: flow.exe
        PortableCommandAlias: flow
    InstallerUrl: {base}/flow-{tag}-x86_64-pc-windows-msvc.zip
    InstallerSha256: {win.upper()}
ManifestType: singleton
ManifestVersion: 1.6.0
"""
    write_utf8("packaging/winget/prism-universe.flow-lang.yaml", winget)
    print(f"Updated all packaging manifests for {tag}!")


if __name__ == "__main__":
    main()
