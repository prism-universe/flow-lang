"""Updates packaging/{scoop,homebrew,winget} manifests with exact SHA-256 hashes from a GitHub Release."""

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


def replace_file(path: str, replacements: dict):
    with open(path, "r", encoding="utf-8") as f:
        data = f.read()
    for old, new in replacements.items():
        data = data.replace(old, new)
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)


def main():
    tag = sys.argv[1] if len(sys.argv) > 1 else "v1.0.0"
    sums = fetch_sums(tag)
    win = sums[f"flow-{tag}-x86_64-pc-windows-msvc.zip"]
    lin = sums[f"flow-{tag}-x86_64-unknown-linux-gnu.tar.gz"]
    mac_arm = sums[f"flow-{tag}-aarch64-apple-darwin.tar.gz"]
    mac_x64 = sums[f"flow-{tag}-x86_64-apple-darwin.tar.gz"]

    replace_file("packaging/scoop/flow.json", {"UPDATE_FROM_SHA256SUMS_TXT": win})
    replace_file("packaging/winget/prism-universe.flow-lang.yaml", {"UPDATE_FROM_SHA256SUMS_TXT": win.upper()})
    replace_file(
        "packaging/homebrew/flow.rb",
        {
            "UPDATE_FROM_SHA256SUMS_TXT_MAC_ARM64": mac_arm,
            "UPDATE_FROM_SHA256SUMS_TXT_MAC_X64": mac_x64,
            "UPDATE_FROM_SHA256SUMS_TXT_LINUX_X64": lin,
        },
    )
    print(f"Updated all packaging manifests for {tag}!")


if __name__ == "__main__":
    main()
