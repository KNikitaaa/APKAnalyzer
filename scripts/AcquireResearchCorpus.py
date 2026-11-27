"""Container-only acquisition of historical research APKs. Never imports or executes APK code.

Run through Invoke-IsolatedMalwareEvaluation.ps1. No extraction to a host directory.
"""
import hashlib
import io
import json
import os
import pathlib
import sys
import urllib.request
import zipfile
import pyzipper


def verify_existing(rows):
    records = json.loads(pathlib.Path("/corpus/acquisition.json").read_text())
    expected = {row["archive"]: row for row in rows}
    files = set()
    for record in records:
        row = expected[record["archive"]]
        for key in ("url", "commit", "gitBlobSha1", "size", "family"):
            if record[key] != row[key]:
                raise ValueError("Acquisition metadata differs from selected manifest")
        name = record["sha256"] + ".apk"
        if len(record["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in record["sha256"]) or name != record["file"]:
            raise ValueError("Invalid quarantine filename")
        path = pathlib.Path("/corpus/real-malware") / name
        if path.is_symlink() or path.stat().st_size != record["sizeBytes"]:
            raise ValueError("Quarantine size/type mismatch")
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != record["sha256"]:
            raise ValueError("Quarantine SHA-256 mismatch")
        files.add(name)
    if {r["archive"] for r in records} != set(expected):
        raise ValueError("Missing archive family in acquisition metadata")
    actual = {p.name for p in pathlib.Path("/corpus/real-malware").glob("*.apk")}
    if files != actual:
        raise ValueError("Unexpected or stale APKs in quarantine; choose a new dedicated volume")
    print("Verified quarantine:", len(files), "unique APKs; no stale files", flush=True)


def main():
    if not pathlib.Path("/.dockerenv").exists() or os.environ.get("APK_ANALYZER_ISOLATED") != "1":
        raise RuntimeError("Use the isolated Docker runner; host acquisition is disabled")
    rows = json.loads(pathlib.Path("/config/manifest.json").read_text())
    if "--verify" in sys.argv:
        verify_existing(rows)
        return
    destination = pathlib.Path("/corpus/real-malware")
    destination.mkdir(exist_ok=True)
    records = []
    for row in rows:
        if not 0 < row["size"] <= 64 * 1024 * 1024:
            raise ValueError("Archive exceeds acquisition budget")
        expected = "https://raw.githubusercontent.com/sk3ptre/AndroidMalware_2020/" + row["commit"] + "/" + row["archive"]
        if row["url"] != expected or "/" in row["archive"] or len(row["commit"]) != 40:
            raise ValueError("Source is not pinned to the reviewed repository commit")
        with urllib.request.urlopen(row["url"], timeout=60) as response:
            data = response.read(row["size"] + 1)
        if len(data) != row["size"]:
            raise ValueError("Archive size mismatch")
        git_hash = hashlib.sha1(b"blob " + str(len(data)).encode() + b"\0" + data).hexdigest()
        if git_hash != row["gitBlobSha1"]:
            raise ValueError("Pinned Git blob identity mismatch")
        archive_hash = hashlib.sha256(data).hexdigest()
        selected = 0
        with pyzipper.AESZipFile(io.BytesIO(data)) as archive:
            if len(archive.infolist()) > 1000:
                raise ValueError("Too many archive entries")
            for entry in sorted(archive.infolist(), key=lambda item: item.filename):
                if entry.is_dir() or entry.filename.startswith("__MACOSX/"):
                    continue
                if not 0 < entry.file_size <= 100 * 1024 * 1024:
                    raise ValueError("Extracted file exceeds budget")
                with archive.open(entry, pwd=b"infected") as stream:
                    payload = stream.read(entry.file_size + 1)
                if len(payload) != entry.file_size:
                    raise ValueError("Extracted size mismatch")
                if not zipfile.is_zipfile(io.BytesIO(payload)):
                    continue
                with zipfile.ZipFile(io.BytesIO(payload)) as apk:
                    if "AndroidManifest.xml" not in apk.namelist():
                        continue
                sha = hashlib.sha256(payload).hexdigest()
                name = sha + ".apk"
                (destination / name).write_bytes(payload)
                records.append(row | dict(file=name, sha256=sha, sizeBytes=len(payload),
                    archiveSha256=archive_hash, originalEntry=entry.filename, kind="REAL_MALWARE"))
                selected += 1
                if selected >= row["maxExtractedSamples"]:
                    break
        if not selected:
            raise ValueError("No APK found in " + row["archive"])
        print(row["family"], selected, "APK(s) saved only in Docker volume", flush=True)
    pathlib.Path("/corpus/acquisition.json").write_text(json.dumps(records, indent=2) + "\n")
    verify_existing(rows)


if __name__ == "__main__":
    main()
