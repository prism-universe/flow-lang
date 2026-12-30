"""Builds the static, capability-indexed Flow package registry index (`registry/index.json`)."""

import hashlib
import json
import os
import subprocess

FLOW = os.path.abspath("flow-rs/target/release/flow.exe" if os.name == "nt" else "flow-rs/target/release/flow")


def main():
    pkg_dir = "registry/packages"
    entries = []
    for fname in sorted(os.listdir(pkg_dir)):
        if not fname.endswith(".fl"):
            continue
        path = os.path.join(pkg_dir, fname)
        with open(path, "rb") as f:
            raw = f.read()
        digest = hashlib.sha256(raw).hexdigest()
        res = subprocess.run([FLOW, "inspect", "--json", path], capture_output=True, text=True, check=True)
        info = json.loads(res.stdout)
        entries.append({
            "name": os.path.splitext(fname)[0],
            "version": "1.0.0",
            "source": path.replace("\\", "/"),
            "sha256": digest,
            "license": "Apache-2.0",
            "postinstall": False,
            "required_capabilities": info["required_capabilities"],
            "required_ffi": info["required_ffi"],
            "functions": [fn["name"] for fn in info["functions"]],
            "contracts_proven": sum(1 for p in info["contract_proofs"] if p["status"] == "proven"),
        })
    index = {"schema_version": 1, "packages": entries}
    with open("registry/index.json", "w", encoding="utf-8") as f:
        json.dump(index, f, indent=2)
        f.write("\n")
    print(f"Wrote registry/index.json with {len(entries)} package(s)")


if __name__ == "__main__":
    main()
