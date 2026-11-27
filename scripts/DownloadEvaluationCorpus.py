"""Download pinned benign evaluation APKs without installing or executing them.

Only maintainer-curated HTTPS manifests are accepted. Hashes establish identity,
not a malware-free verdict. Payloads stay in the ignored local samples directory.
"""
import argparse
import hashlib
import json
import pathlib
import re
import time
import urllib.parse
import urllib.request

MAX_FILE = 300 * 1024 * 1024
MAX_CORPUS = 2 * 1024 * 1024 * 1024
SOURCE_HOSTS = {"github.com", "f-droid.org"}
DOWNLOAD_HOSTS = SOURCE_HOSTS | {"release-assets.githubusercontent.com", "objects.githubusercontent.com"}


def validate_manifest(rows):
    if not isinstance(rows, list) or not rows:
        raise ValueError("Manifest must be a nonempty list")
    names = set()
    total = 0
    for row in rows:
        name = row["file"]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+\.apk", name) or name.casefold() in names:
            raise ValueError("Unsafe or duplicate APK filename")
        names.add(name.casefold())
        if not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
            raise ValueError("Expected a pinned SHA-256")
        url = urllib.parse.urlsplit(row["url"])
        if url.scheme != "https" or url.hostname not in SOURCE_HOSTS or url.username or url.password or url.port not in (None, 443):
            raise ValueError("Only GitHub/F-Droid HTTPS sources are allowed")
        size = row["size"]
        if type(size) is not int or not 0 < size <= MAX_FILE:
            raise ValueError("Invalid or oversized file")
        total += size
    if total > MAX_CORPUS:
        raise ValueError("Corpus exceeds the 2 GiB budget")
    return rows


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_operation(action):
    """Windows scanners may briefly hold a completed APK; preserve verified bytes while retrying."""
    for attempt in range(20):
        try:
            return action()
        except PermissionError:
            if attempt == 19:
                raise
            time.sleep(0.5)


class PinnedRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        if target.scheme != "https" or target.hostname not in DOWNLOAD_HOSTS or target.username or target.password or target.port not in (None, 443):
            raise ValueError("Redirect outside allowed HTTPS download hosts")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download(row, destination):
    target = destination / row["file"]
    if target.is_symlink():
        raise ValueError("Refusing a symlink target")
    if target.exists() and target.stat().st_size == row["size"] and sha256(target) == row["sha256"]:
        print("Already verified", row["file"], flush=True)
        return
    partial = target.with_suffix(".apk.download")
    if partial.is_symlink():
        raise ValueError("Refusing a symlink partial")
    if partial.exists() and partial.stat().st_size == row["size"] and sha256(partial) == row["sha256"]:
        file_operation(lambda: partial.replace(target))
        print("Verified saved download", row["file"], flush=True)
        return
    opener = urllib.request.build_opener(PinnedRedirects())
    for attempt in range(3):
        try:
            request = urllib.request.Request(row["url"], headers={"User-Agent": "APKAnalyzer-corpus/1"})
            with opener.open(request, timeout=60) as response, partial.open("wb") as output:
                length = response.headers.get("Content-Length")
                if length is not None and int(length) != row["size"]:
                    raise ValueError("Unexpected Content-Length")
                count = 0
                for chunk in iter(lambda: response.read(256 * 1024), b""):
                    count += len(chunk)
                    if count > row["size"]:
                        raise ValueError("Download exceeded pinned size")
                    output.write(chunk)
            if partial.stat().st_size != row["size"] or sha256(partial) != row["sha256"]:
                raise ValueError("Size/SHA-256 mismatch: " + row["file"])
            file_operation(lambda: partial.replace(target))
            print("Verified", row["file"], flush=True)
            return
        except Exception:
            file_operation(lambda: partial.unlink(missing_ok=True))
            if attempt == 2:
                raise
            time.sleep(1 + attempt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=pathlib.Path)
    parser.add_argument("destination", type=pathlib.Path)
    args = parser.parse_args()
    rows = validate_manifest(json.loads(args.manifest.read_text(encoding="utf-8-sig")))
    args.destination.mkdir(parents=True, exist_ok=True)
    for row in rows:
        download(row, args.destination)


if __name__ == "__main__":
    main()
