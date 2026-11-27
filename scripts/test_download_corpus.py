import pathlib
import tempfile
import unittest
import urllib.request
from unittest.mock import patch

from DownloadEvaluationCorpus import validate_manifest, download, PinnedRedirects, MAX_FILE


class DownloadCorpusTest(unittest.TestCase):
    row = dict(file="sample.apk", sha256="a" * 64, size=3, url="https://f-droid.org/repo/sample.apk")

    def test_untrusted_or_ambiguous_manifests_fail_before_download(self):
        for changes in [dict(file="../escape.apk"), dict(sha256="bad"), dict(size=MAX_FILE + 1),
                        dict(size=-1), dict(url="http://f-droid.org/repo/a.apk"),
                        dict(url="https://f-droid.org.evil.example/a.apk"),
                        dict(url="https://user:secret@f-droid.org/repo/a.apk")]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                validate_manifest([self.row | changes])
        with self.assertRaises(ValueError):
            validate_manifest([self.row, self.row | dict(file="SAMPLE.apk")])

    def test_redirects_cannot_escape_the_download_allowlist(self):
        handler = PinnedRedirects()
        for url in ["http://f-droid.org/a.apk", "https://example.org/a.apk", "https://127.0.0.1/a.apk"]:
            with self.subTest(url=url), self.assertRaises(ValueError):
                handler.redirect_request(urllib.request.Request(self.row["url"]), None, 302, "", {}, url)

    def test_corrupt_download_keeps_existing_target_and_removes_partial(self):
        class Response:
            headers = {"Content-Length": "3"}
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self, size):
                if hasattr(self, "read_once"): return b""
                self.read_once = True
                return b"bad"
        class Opener:
            def open(self, *args, **kwargs): return Response()
        with tempfile.TemporaryDirectory() as directory:
            destination = pathlib.Path(directory)
            target = destination / self.row["file"]
            target.write_bytes(b"old")
            with patch("urllib.request.build_opener", return_value=Opener()), patch("time.sleep"), self.assertRaises(ValueError):
                download(self.row, destination)
            self.assertEqual(b"old", target.read_bytes())
            self.assertFalse(target.with_suffix(".apk.download").exists())


if __name__ == "__main__": unittest.main()
