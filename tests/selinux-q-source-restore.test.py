"""Offline transport/ZIP controls; fixtures are invented bytes, never ROM inputs."""

import importlib.util
import io
import json
import os
import pathlib
import signal
import stat
import struct
import sys
import tempfile
import time
import unittest
import warnings
import zipfile
from unittest import mock

sys.dont_write_bytecode = True
PROJECT = pathlib.Path(__file__).absolute().parents[1]
SPEC = importlib.util.spec_from_file_location("source_restore", PROJECT / "compat/selinux-q-platform-build/restore-source.py")
R = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(R)
LOCAL_TEMP = "/data/data/com.termux/files/usr/tmp/opencode"
FIXTURE_ROOT = LOCAL_TEMP if os.path.isdir(LOCAL_TEMP) else tempfile.gettempdir()
RUN = "48334170005"
STORAGE = "https://fixtures.blob.core.windows.net/source.zip?signed=synthetic"


def archive(entries=None):
    entries = entries if entries is not None else [("work/sources/p/header.h", b"invented source\n"),
                                                  ("tree-evidence/p/_root.json", b"invented tree\n"),
                                                  ("alias-evidence/p/header.link", b"target.h"),
                                                  ("work/frozen-inputs/fixture.txt", b"invented frozen input\n")]
    target = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
        warnings.simplefilter("ignore", UserWarning)
        for name, data in entries:
            zipped.writestr(name, data)
    return target.getvalue()


def metadata(data):
    return {"total_count": 1, "artifacts": [{"id": 16300539584, "name": R.ARTIFACT_NAME,
            "size_in_bytes": len(data), "expired": False, "expires_at": "2099-01-01T00:00:00Z",
            "archive_download_url": R.API + "/actions/artifacts/16300539584/zip", "workflow_run": {"id": int(RUN)}}]}


class Response(io.BytesIO):
    def __init__(self, body=b"", status=200, headers=None, on_read=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}
        self.reads = 0
        self.on_read = on_read

    def read(self, count=-1):
        self.reads += 1
        if self.on_read:
            self.on_read()
        return super().read(count)


class Opener:
    def __init__(self, data, meta=None, storage=None, redirect=None):
        self.responses = [Response(json.dumps(meta if meta is not None else metadata(data)).encode()),
                          redirect if redirect is not None else Response(status=302, headers={"Location": STORAGE}),
                          storage if storage is not None else Response(data)]
        self.calls = []

    def open(self, request, timeout):
        self.calls.append((request.full_url, dict(request.header_items()), timeout))
        if len(self.calls) > len(self.responses):
            raise AssertionError("Unexpected request/retry")
        return self.responses[len(self.calls) - 1]


class RestoreTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="selinux-restore-test-", dir=FIXTURE_ROOT)
        self.root = self.temporary.name
        self.destination = os.path.join(self.root, "cache")

    def tearDown(self):
        self.temporary.cleanup()

    def restore(self, data, **options):
        opener = options.pop("opener", Opener(data))
        result = R.restore(RUN, self.destination, self.root, "invented-token", opener=opener, **options)
        return result, opener

    def reject_archive(self, data, expected=Exception):
        opener = Opener(data)
        with self.assertRaises(expected):
            self.restore(data, opener=opener)
        self.assertEqual(len(opener.calls), 3)
        self.assertTrue(all(response.closed for response in opener.responses))
        self.assertEqual(os.listdir(self.root), [])

    def test_production_caps_and_input_validation_precede_any_request(self):
        self.assertEqual((R.MAX_COMPRESSED, R.MAX_EXPANDED, R.MAX_ENTRIES, R.MAX_FILE, R.DEADLINE_SECONDS),
                         (16 * 1024 * 1024, 32 * 1024 * 1024, 2000, 4 * 1024 * 1024, 300))
        self.assertEqual(R.source_run(str(R.MAX_SAFE_INTEGER)), R.MAX_SAFE_INTEGER)
        for run in [None, True, 1, "", "0", "-1", "01", "1.0", " 1", "1\n", "1;echo", str(R.MAX_SAFE_INTEGER + 1), "9" * 100]:
            with self.subTest(run=run):
                opener = Opener(archive())
                with self.assertRaises(R.RestoreError):
                    R.restore(run, self.destination, self.root, "invented-token", opener=opener)
                self.assertEqual(opener.calls, [])
        with self.assertRaises(R.RestoreError):
            R.require_hosted({})

    def test_success_uses_fixed_repo_name_and_omits_token_from_storage(self):
        data = archive()
        result, opener = self.restore(data)
        self.assertEqual(result, {"artifactId": 16300539584, "compressedBytes": len(data), "entries": 4,
                                  "expandedBytes": sum(len(value) for value in [b"invented source\n", b"invented tree\n", b"target.h", b"invented frozen input\n"])})
        self.assertEqual(pathlib.Path(self.destination, "work/sources/p/header.h").read_bytes(), b"invented source\n")
        self.assertEqual(os.listdir(self.root), ["cache"])
        self.assertIn(f"{R.API}/actions/runs/{RUN}/artifacts?name={R.ARTIFACT_NAME}&per_page=100", opener.calls[0][0])
        self.assertEqual(opener.calls[1][0], metadata(data)["artifacts"][0]["archive_download_url"])
        self.assertTrue(all("Authorization" in headers for _, headers, _ in opener.calls[:2]))
        self.assertNotIn("Authorization", opener.calls[2][1])
        self.assertTrue(all(response.closed for response in opener.responses))
        self.assertTrue(all(0 < timeout <= 30 for _, _, timeout in opener.calls))

    def test_metadata_missing_ambiguous_wrong_run_size_or_expiry_never_downloads(self):
        data = archive()
        mutations = [lambda m: m.update(total_count=0, artifacts=[]),
                     lambda m: m.update(total_count=2, artifacts=m["artifacts"] * 2),
                     lambda m: m.update(total_count=2),
                     lambda m: m["artifacts"][0].update(size_in_bytes=R.MAX_COMPRESSED + 1),
                     lambda m: m["artifacts"][0].update(size_in_bytes=True),
                     lambda m: m["artifacts"][0].update(expired=True),
                     lambda m: m["artifacts"][0].update(expires_at="2000-01-01T00:00:00Z"),
                     lambda m: m["artifacts"][0].update(expires_at="invalid"),
                     lambda m: m["artifacts"][0].update(name="other-name"),
                     lambda m: m["artifacts"][0].update(workflow_run={"id": int(RUN) + 1}),
                     lambda m: m["artifacts"][0].update(archive_download_url="https://other.invalid/zip")]
        for mutate in mutations:
            m = metadata(data)
            mutate(m)
            opener = Opener(data, meta=m)
            with self.subTest(metadata=m), self.assertRaises(R.RestoreError):
                self.restore(data, opener=opener)
            self.assertEqual(len(opener.calls), 1)
            self.assertTrue(opener.responses[0].closed)
            self.assertEqual(os.listdir(self.root), [])

    def test_selects_only_the_fixed_named_artifact_among_other_run_outputs(self):
        data = archive()
        meta = metadata(data)
        meta["artifacts"].insert(0, {"id": 99, "name": "unrelated-reports"})
        meta["total_count"] = 2
        result, opener = self.restore(data, opener=Opener(data, meta=meta))
        self.assertEqual(result["artifactId"], 16300539584)
        self.assertEqual(len(opener.calls), 3)

    def test_expiry_is_rechecked_after_download_before_extraction(self):
        data = archive()
        opener = Opener(data)
        times = iter([1700000000, 5000000000])
        with self.assertRaisesRegex(R.RestoreError, "expired"):
            self.restore(data, opener=opener, now=lambda: next(times))
        self.assertEqual(len(opener.calls), 3)
        self.assertTrue(all(response.closed for response in opener.responses))
        self.assertEqual(os.listdir(self.root), [])

    def test_redirects_are_single_https_storage_hops_without_credentials(self):
        for location in ["http://fixtures.blob.core.windows.net/zip", "https://other.invalid/zip", "https://user:secret@fixtures.blob.core.windows.net/zip", STORAGE + "#fragment", "../zip", "https://fixtures.blob.core.windows.net/\nzip", "https://fixtures.blob.core.windows.net:invalid/zip"]:
            opener = Opener(archive(), redirect=Response(status=302, headers={"Location": location}))
            with self.subTest(location=location), self.assertRaises(R.RestoreError):
                self.restore(archive(), opener=opener)
            self.assertEqual(len(opener.calls), 2)
            self.assertTrue(all(r.closed for r in opener.responses[:2]))
        opener = Opener(archive(), storage=Response(status=302, headers={"Location": STORAGE}))
        with self.assertRaises(R.RestoreError):
            self.restore(archive(), opener=opener)
        self.assertEqual(len(opener.calls), 3)

    def test_stream_caps_headers_truncation_and_encoding_cancel_and_cleanup(self):
        data = archive()
        variants = [Response(data, headers={"Content-Length": str(R.MAX_COMPRESSED + 1)}),
                    Response(data, headers={"Content-Length": str(len(data) + 1)}),
                    Response(data, headers={"Content-Encoding": "gzip"}), Response(data[:-1]), Response(data + b"extra")]
        for response in variants:
            opener = Opener(data, storage=response)
            with self.subTest(headers=response.headers), self.assertRaises(R.RestoreError):
                self.restore(data, opener=opener)
            self.assertTrue(response.closed)
            self.assertEqual(len(opener.calls), 3)
            self.assertEqual(os.listdir(self.root), [])
        response = Response(b"x" * 100)
        with self.assertRaises(R.RestoreError), mock.patch.object(R, "MAX_COMPRESSED", len(data) - 1):
            self.restore(data, opener=Opener(data))
        with self.assertRaises(R.RestoreError):
            R.copy_bounded(response, io.BytesIO(), 8, R.Deadline())
        self.assertEqual(response.tell(), 9)
        opener = Opener(data)
        with self.assertRaises(R.RestoreError), mock.patch.object(R, "MAX_METADATA", 8):
            self.restore(data, opener=opener)
        self.assertTrue(opener.responses[0].closed)
        self.assertEqual(len(opener.calls), 1)

    def test_paths_duplicates_aliases_and_file_directory_collisions_reject_before_extraction(self):
        for member in ["../escape", "/absolute", "a//b", "a/./b", "a/../b", "a\\b", "a:b", "nonascii-\u00e9"]:
            with self.subTest(member=member):
                self.reject_archive(archive([(member, b"invented")]), R.RestoreError)
        for entries in [[("same", b"one"), ("same", b"two")], [("parent", b"file"), ("parent/child", b"child")]]:
            self.reject_archive(archive(entries), R.RestoreError)
        for mode in [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFBLK]:
            info = zipfile.ZipInfo("alias")
            info.create_system = 3
            info.external_attr = (mode | 0o777) << 16
            self.reject_archive(archive([(info, b"outside")]), R.RestoreError)
        self.reject_archive(archive([("abc", b"text")]).replace(b"abc", b"a\0c"), R.RestoreError)

    def test_entry_file_and_aggregate_limits_fail_before_output_reservation(self):
        self.reject_archive(archive([(f"entry-{i}", b"") for i in range(R.MAX_ENTRIES + 1)]), R.RestoreError)
        self.reject_archive(archive([("large", b"x" * (R.MAX_FILE + 1))]), R.RestoreError)
        data = bytearray(archive([(f"entry-{i}", b"") for i in range(9)]))
        position = 0
        while True:
            position = data.find(b"PK\x01\x02", position)
            if position < 0:
                break
            struct.pack_into("<I", data, position + 24, R.MAX_FILE)
            position += 46
        self.reject_archive(bytes(data), R.RestoreError)

    def test_unsupported_compression_encryption_and_zip64_fail_closed(self):
        original = archive([("file", b"text")])
        for field, value in [(10, 99), (8, 1)]:
            data = bytearray(original)
            position = data.index(b"PK\x01\x02")
            struct.pack_into("<H", data, position + field, value)
            self.reject_archive(bytes(data), R.RestoreError)
        data = bytearray(original)
        struct.pack_into("<H", data, len(data) - 12, 65535)
        self.reject_archive(bytes(data), R.RestoreError)

    def test_crc_or_expanded_stream_corruption_is_not_retried_and_cleans_partial_output(self):
        info = zipfile.ZipInfo("file")
        data = bytearray(archive([(info, b"actual CRC bytes")]))
        data[data.index(b"actual CRC bytes")] ^= 1
        self.reject_archive(bytes(data), zipfile.BadZipFile)
        with mock.patch.object(R.zipfile.ZipFile, "open", return_value=io.BytesIO(b"larger than declared")):
            self.reject_archive(archive([("file", b"x")]), R.RestoreError)

    def test_foreign_output_files_directories_symlinks_and_ancestors_are_preserved(self):
        data = archive()
        for kind in ["file", "directory", "symlink"]:
            if kind == "file":
                pathlib.Path(self.destination).write_bytes(b"foreign")
            elif kind == "directory":
                os.mkdir(self.destination)
                pathlib.Path(self.destination, "foreign").write_bytes(b"foreign")
            else:
                os.symlink(os.path.join(self.root, "absent"), self.destination)
            opener = Opener(data)
            with self.subTest(kind=kind), self.assertRaises(R.RestoreError):
                self.restore(data, opener=opener)
            self.assertEqual(opener.calls, [])
            with self.assertRaises(R.RestoreError):
                R.extract_archive(io.BytesIO(data), self.destination, self.root, R.Deadline())
            if kind == "directory":
                self.assertEqual(pathlib.Path(self.destination, "foreign").read_bytes(), b"foreign")
                os.unlink(os.path.join(self.destination, "foreign"))
                os.rmdir(self.destination)
            else:
                if kind == "file":
                    self.assertEqual(pathlib.Path(self.destination).read_bytes(), b"foreign")
                os.unlink(self.destination)
        os.symlink(self.root, os.path.join(self.root, "alias"))
        with self.assertRaises(R.RestoreError):
            R.destination_path(os.path.join(self.root, "alias/cache"), os.path.join(self.root, "alias"))

    def test_deadline_cancels_network_and_extraction_with_owned_cleanup(self):
        data = archive()
        tick = [0]
        deadline = R.Deadline(clock=lambda: tick[0])
        opener = Opener(data)
        opener.responses[2].on_read = lambda: tick.__setitem__(0, 301)
        with self.assertRaisesRegex(R.RestoreError, "deadline"):
            self.restore(data, opener=opener, deadline=deadline)
        self.assertTrue(all(response.closed for response in opener.responses))
        self.assertEqual(os.listdir(self.root), [])

        class DuringExtraction:
            def remaining(inner):
                if os.path.isdir(self.destination) and any(p.is_file() for p in pathlib.Path(self.destination).rglob("*")):
                    raise R.RestoreError("Source restore deadline exceeded")
                return 300

        opener = Opener(data)
        with self.assertRaisesRegex(R.RestoreError, "deadline"):
            self.restore(data, opener=opener, deadline=DuringExtraction())
        self.assertEqual(os.listdir(self.root), [])
        self.assertTrue(all(response.closed for response in opener.responses))

    def test_process_alarm_interrupts_blocking_work_and_restores_handler(self):
        before = signal.getsignal(signal.SIGALRM)
        with mock.patch.object(R, "DEADLINE_SECONDS", 0.02):
            with self.assertRaisesRegex(R.RestoreError, "deadline"), R.restore_alarm():
                time.sleep(0.1)
        self.assertEqual(signal.getsignal(signal.SIGALRM), before)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
