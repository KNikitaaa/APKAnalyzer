"""Generate an offline catalogue only from an authenticated F-Droid v2 index.
Usage: python scripts/GenerateFdroidSigners.py <java executable>
Download entry.jar and index-v2.json from https://f-droid.org/repo/ into build/trust first.
"""
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

root = Path(__file__).resolve().parent.parent
def require(condition, message):
    if not condition:
        raise ValueError(message)

work = root / "build/trust"
subprocess.run([sys.argv[1], str(root / "scripts/VerifyFdroidIndex.java"),
                str(work / "entry.jar"), str(work / "entry-verified.json")], check=True)
entry = json.loads((work / "entry-verified.json").read_text())
raw = (work / "index-v2.json").read_bytes()
require(len(raw) == entry["index"]["size"], "Index size mismatch")
require(hashlib.sha256(raw).hexdigest() == entry["index"]["sha256"], "Index hash mismatch")
require(-86400000 <= int(time.time() * 1000) - entry["timestamp"] <= 14 * 86400000, "Stale index")
target = root / "core/src/main/resources/trust/fdroid-signers.json"
if target.exists():
    require(entry["timestamp"] >= json.loads(target.read_text())["timestamp"], "Index rollback")
index = json.loads(raw)
packages = {}
for package, app in sorted(index["packages"].items()):
    require(re.fullmatch(r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+", package), "Invalid package")
    sets = set()
    for version in app["versions"].values():
        signers = tuple(sorted(version["manifest"].get("signer", {}).get("sha256", [])))
        if not signers:
            continue
        require(all(re.fullmatch(r"[0-9a-f]{64}", signer) for signer in signers), "Invalid certificate")
        sets.add(signers)
    if sets:
        packages[package] = sorted(sets)
result = dict(format=1, source="https://f-droid.org/repo/", timestamp=entry["timestamp"],
              indexSha256=entry["index"]["sha256"], packages=packages)
target.parent.mkdir(parents=True, exist_ok=True)
encoded = json.dumps(result, ensure_ascii=True, separators=(",", ":")) + "\n"
require(len(encoded.encode("utf-8")) <= 2 * 1024 * 1024, "Catalogue exceeds Android parser budget")
target.write_text(encoded, encoding="utf-8")
print(f"Authenticated catalogue: {len(packages)} packages, {target.stat().st_size} bytes")
