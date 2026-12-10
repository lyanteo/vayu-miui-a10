"""Invented retained reports/ZIPs only; no actual inventory or network access."""

import copy
import contextlib
import gzip
import importlib.util
import io
import json
import os
import pathlib
import stat
import struct
import sys
import tempfile
import unittest
import warnings
import zipfile
from unittest import mock

sys.dont_write_bytecode = True
PROJECT = pathlib.Path(__file__).absolute().parents[1]
SPEC = importlib.util.spec_from_file_location("existing_projection", PROJECT / "compat/selinux-q-platform-build/project-existing.py")
P = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(P)
LOCAL_TEMP = "/data/data/com.termux/files/usr/tmp/opencode"
FIXTURE_ROOT = LOCAL_TEMP if os.path.isdir(LOCAL_TEMP) else tempfile.gettempdir()
STORAGE = "https://fixtures.blob.core.windows.net/fixture.zip?signed=synthetic"


def pin(data):
    return {"bytes": len(data), "sha256": P.digest(data)}


def archive(entries):
    output = io.BytesIO()
    with warnings.catch_warnings(), zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as target:
        warnings.simplefilter("ignore", UserWarning)
        for name, data in entries:
            target.writestr(name, data)
    return output.getvalue()


def symbol(name, index, **changes):
    return {"index": index, "name": name, "version": None, "provider": None, "default": True,
            "binding": "GLOBAL", "type": "FUNC", "visibility": "DEFAULT", "size": 0,
            "section": 0, "value": 0, **changes}


def fixtures(detail_count=20):
    report = {"run": str(P.RUN), "status": "complete-q-libselinux-lane-blocked", "donor": {}, "inspected": [],
              **{key: False for key in ("dynamicAbiChecksPassedBothAbis", "policyLoadValidated", "readyToPackage", "readyToFlash", "deviceBootTested")},
              "historical": {"neverallowStatementsInStock": 5350, "neverallowConflictChecks": 16, "conflictingCandidateAllows": 8, "unresolved": True}}
    evidence = {}
    for abi, abi_key, original_count, donor_count in P.LANES:
        names = ["libselinux.so"] + [f"libfixture{i}.so" for i in range(1, 10)]
        providers = [{"abi": abi_key, "soname": name, "sha256": P.digest((abi + name).encode()), "bytes": 1234,
                      "needed": names[1:] if i == 0 else [], "imports": [], "exports": [], "unsupported": [],
                      "path": "/synthetic/" + name, "cache": "invented", "source": "/invented/" + name}
                     for i, name in enumerate(names)]
        unsupported = providers[1]
        for i in range(detail_count):
            name = f"unsupported_export_{i}"
            unsupported["unsupported"].append({"name": name, "reason": "unproved-export-section"})
            unsupported["exports"].append(symbol(name, i + 1, size=8, section=0xfff1, value=0x1000 + i * 8))
        for lib, name, kind, size in ((providers[2], "stderr", "OBJECT", 8), (providers[2], "strlen", "IFUNC", 32),
                                      (providers[2], "getauxval", "FUNC", 16), (providers[2], "__aeabi_memcpy", "FUNC", 16),
                                      (providers[3], "__aeabi_memcpy", "FUNC", 24)):
            lib["exports"].append(symbol(name, len(lib["exports"]) + 1, type=kind, size=size, section=1, value=0x2000))
        providers[3]["exports"][-1]["binding"] = "WEAK"
        for i in range(60):
            providers[2]["exports"].append(symbol(f"data_{i}", len(providers[2]["exports"]) + 1, type="OBJECT", size=4, section=2, value=0x3000 + i * 4))

        def context(root, count):
            root["imports"] = [symbol("stderr", 1, type="OBJECT"), symbol("strlen", 2),
                               symbol("getauxval", 3, type="NOTYPE", binding="WEAK"), symbol("__aeabi_memcpy", 4),
                               symbol("missing_api", 5)]
            root["imports"].extend(symbol(f"data_{i}", i + 6, type="OBJECT") for i in range(count - 6))
            gaps = [{"requester": names[1], "abi": abi_key, "reason": "unsupported-elf-obligations", "details": unsupported["unsupported"]}]
            reasons = ["data-size-unproved-or-different", "IFUNC-resolver-unproved", "NOTYPE-kind-unproved", "ambiguous-symbol-provider", "missing-symbol"]
            for i, request in enumerate(root["imports"]):
                gaps.append({"requester": root["soname"], "abi": abi_key, "reason": reasons[i] if i < 5 else reasons[0],
                             **{field: request[field] for field in ("name", "version", "provider", "binding", "type", "size")}})
            return {"abi": abi_key, "passed": False, "weakImportsRequired": True, "providerOrder": names,
                    "checkedImports": len(root["imports"]), "bindings": [], "gaps": gaps}

        donor_closure = context(providers[0], donor_count)
        original_root = copy.deepcopy(providers[0])
        original_root["sha256"] = P.digest((abi + "original").encode())
        original_closure = context(original_root, original_count)
        evidence[f"elf-evidence/{abi}/donor.json"] = {"providers": providers, "libselinux": providers[0], "closure": donor_closure}
        evidence[f"elf-evidence/{abi}/original.json"] = {"elf": original_root, "closure": original_closure, "originalMatch": None}
        report["donor"][abi_key] = {"providers": [{key: lib[key] for key in ("soname", "sha256", "bytes", "needed", "path", "cache", "source")} for lib in providers],
                                    "closurePassed": False, "closureGapCount": donor_count}
        prefix = [{**{key: value for key, value in gap.items() if key != "details"}, "detailsCount": len(gap.get("details", []))} for gap in original_closure["gaps"][:32]]
        report["inspected"].append({"abi": abi, "variant": "original", **{key: original_root[key] for key in ("sha256", "bytes", "soname", "needed")},
                                    "dependencyClosure": {"gapCount": original_count, "checkedImports": original_closure["checkedImports"], "gaps": prefix}})
    return report, evidence


class Response(io.BytesIO):
    def __init__(self, data=b"", status=200, headers=None):
        super().__init__(data)
        self.status = status
        self.headers = headers or {}


class Opener:
    def __init__(self, responses):
        self.responses, self.calls = responses, []

    def open(self, request, timeout):
        self.calls.append((request.full_url, dict(request.header_items()), timeout))
        if len(self.calls) > len(self.responses):
            raise AssertionError("Unexpected request/retry")
        return self.responses[len(self.calls) - 1]


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="selinux-project-test-", dir=FIXTURE_ROOT)
        self.root = self.temporary.name
        self.destination = os.path.join(self.root, "result")

    def tearDown(self):
        self.temporary.cleanup()

    def test_fixed_production_contract_and_host_guard(self):
        self.assertEqual(P.RUN, 48609271085)
        self.assertEqual(P.HEAD, "db8d4ab05b393230fbdeae73fd7c840baed4c10a")
        self.assertEqual([p["id"] for p in P.ARTIFACTS.values()], [16435966140, 16434597392])
        self.assertEqual([p["bytes"] for p in P.ARTIFACTS.values()], [145938, 4900206])
        self.assertEqual((P.MAX_SELECTED, P.MAX_OUTPUT, P.MAX_GZIP), (8 * 1024 * 1024, 2 * 1024 * 1024, 512 * 1024))
        with self.assertRaises(P.T.RestoreError):
            P.T.require_hosted({})
        self.assertTrue(all(value is False for value in P.GATES.values()))

    def test_complete_four_closures_and_all_unsupported_details_are_reconstructible(self):
        report, evidence = fixtures(detail_count=5500)
        projected = P.project(report, evidence)
        self.assertEqual([c["projectedGapCount"] for c in projected["closures"]], [15, 16, 59, 57])
        self.assertEqual(projected["coverage"]["gapCount"], 147)
        self.assertEqual(projected["coverage"]["uniqueUnsupportedDetails"], 11000)
        self.assertEqual(len(projected["unsupportedDetails"]), 2)  # Shared donor/original details are stored once.
        for closure in projected["closures"]:
            abi = "arm64-v8a" if closure["abi"] == "ELF64-machine183" else "armeabi-v7a"
            original = evidence[f'elf-evidence/{abi}/{closure["variant"]}.json']["closure"]["gaps"]
            rebuilt = []
            for record in closure["gaps"]:
                raw = {key: value for key, value in record.items() if key not in ("requesterLibrary", "detailsRef", "requestSymbols", "candidates", "modeledMatchCount")}
                if "detailsRef" in record:
                    details = projected["unsupportedDetails"][record["detailsRef"]]
                    raw["details"] = [{"name": name, "reason": reason} for name, reason, _refs in details["details"]]
                    self.assertEqual(details["detailCount"], 5500)
                    self.assertTrue(all(refs for _name, _reason, refs in details["details"]))
                rebuilt.append(raw)
            self.assertEqual(rebuilt, original)
            self.assertEqual(closure["omittedGapCount"], 0)
        self.assertGreater(len(P.json_bytes(projected)), 131072)  # A 128 KiB cap cannot retain this necessary evidence.
        self.assertLessEqual(len(P.bound_json(projected, P.MAX_OUTPUT)), P.MAX_OUTPUT)

    def test_candidate_facts_keep_zero_sizes_weak_notype_ifunc_and_all_ambiguity(self):
        projected = P.project(*fixtures())
        columns = projected["symbolColumns"]
        facts = lambda ref: dict(zip(columns, projected["symbols"][ref]))
        gaps = projected["closures"][2]["gaps"]
        data = next(g for g in gaps if g.get("name") == "stderr")
        self.assertEqual(facts(data["requestSymbols"][0])["size"], 0)
        self.assertEqual(facts(data["candidates"][0]["symbol"])["size"], 8)
        weak = next(g for g in gaps if g.get("name") == "getauxval")
        self.assertEqual((facts(weak["requestSymbols"][0])["binding"], facts(weak["requestSymbols"][0])["type"]), ("WEAK", "NOTYPE"))
        ifunc = next(g for g in gaps if g.get("name") == "strlen")
        self.assertEqual(facts(ifunc["candidates"][0]["symbol"])["type"], "IFUNC")
        ambiguous = next(g for g in gaps if g.get("name") == "__aeabi_memcpy")
        self.assertEqual(ambiguous["modeledMatchCount"], 2)
        self.assertEqual({facts(c["symbol"])["binding"] for c in ambiguous["candidates"]}, {"GLOBAL", "WEAK"})
        self.assertEqual(len({facts(c["symbol"])["library"] for c in ambiguous["candidates"]}), 2)

    def test_candidates_retain_wrong_provider_and_wrong_version_facts(self):
        report, evidence = fixtures()
        lane = evidence["elf-evidence/armeabi-v7a/donor.json"]
        for lib in lane["providers"][2:4]:
            row = next(r for r in lib["exports"] if r["name"] == "__aeabi_memcpy")
            row["version"] = "SYNTHETIC_Q"
            row["default"] = False
        for role in ("donor", "original"):
            raw = evidence[f"elf-evidence/armeabi-v7a/{role}.json"]
            root = raw["libselinux"] if role == "donor" else raw["elf"]
            request = next(r for r in root["imports"] if r["name"] == "__aeabi_memcpy")
            request.update(version="SYNTHETIC_R", provider="libfixture2.so")
            gap = next(g for g in raw["closure"]["gaps"] if g.get("name") == request["name"])
            gap.update(version=request["version"], provider=request["provider"], reason="missing-symbol")
        summary = report["inspected"][1]["dependencyClosure"]["gaps"]
        gap = next(g for g in summary if g.get("name") == "__aeabi_memcpy")
        gap.update(version="SYNTHETIC_R", provider="libfixture2.so", reason="missing-symbol")
        projected = P.project(report, evidence)
        gap = next(g for g in projected["closures"][2]["gaps"] if g.get("name") == "__aeabi_memcpy")
        self.assertEqual(gap["modeledMatchCount"], 0)
        self.assertEqual(len(gap["candidates"]), 2)
        self.assertEqual({c["providerMatches"] for c in gap["candidates"]}, {False, True})
        self.assertTrue(all(not c["versionMatches"] for c in gap["candidates"]))

    def test_missing_symbol_row_is_reported_without_dropping_detail(self):
        report, evidence = fixtures()
        provider = evidence["elf-evidence/arm64-v8a/donor.json"]["providers"][1]
        provider["exports"].pop(0)
        projected = P.project(report, evidence)
        self.assertEqual(projected["coverage"]["detailsWithoutRetainedSymbolRow"], 1)
        self.assertEqual(len(projected["unsupportedDetails"][0]["details"]), 20)
        self.assertEqual(projected["unsupportedDetails"][0]["details"][0][2], [])

    def test_truncated_closure_prefix_provider_identity_and_historical_mismatches_fail(self):
        for mutate in (
            lambda r, e: e["elf-evidence/armeabi-v7a/original.json"]["closure"]["gaps"].pop(),
            lambda r, e: r["inspected"][0]["dependencyClosure"]["gaps"][0].update(detailsCount=0),
            lambda r, e: e["elf-evidence/arm64-v8a/donor.json"]["providers"][1].update(sha256="0" * 64),
            lambda r, e: r["historical"].update(unresolved=False),
            lambda r, e: e["elf-evidence/armeabi-v7a/donor.json"]["closure"]["providerOrder"].reverse(),
            lambda r, e: e["elf-evidence/armeabi-v7a/original.json"]["closure"].update(checkedImports=0),
        ):
            report, evidence = fixtures()
            mutate(report, evidence)
            with self.assertRaises(P.ProjectionError):
                P.project(report, evidence)

    def test_strict_json_rejects_duplicates_nonfinite_and_truncation(self):
        for data in (b'{"a":1,"a":2}', b'{"x":NaN}', b'{"x":Infinity}', b'{"x":', b'\xff'):
            with self.assertRaises(P.ProjectionError):
                P.parse_json(data)

    def test_manifest_requires_all_members_and_rejects_duplicate_or_unsafe_paths(self):
        records = [{"path": name, "bytes": 2, "sha256": "1" * 64} for name in P.MEMBERS]
        for rows in (records[:-1], records + [records[0]], records + [{**records[0], "path": "../unsafe"}]):
            with self.assertRaises(P.ProjectionError):
                P.manifest_pins({"schema": 1, "files": rows})

    def test_selected_content_sha_length_json_and_missing_member_fail_closed(self):
        deadline = P.T.Deadline()
        data = b'{"synthetic":true}'
        good = archive([("wanted.json", data)])
        self.assertEqual(P.selected_members(good, {"wanted.json": pin(data)}, deadline), {"wanted.json": {"synthetic": True}})
        for body, wanted in ((good, {"absent.json": pin(data)}), (good, {"wanted.json": {**pin(data), "sha256": "0" * 64}}),
                             (good, {"wanted.json": {**pin(data), "bytes": len(data) - 1}}),
                             (archive([("wanted.json", b'{"x":')]), {"wanted.json": pin(b'{"x":')}),
                             (good[:-10], {"wanted.json": pin(data)})):
            with self.assertRaises(Exception):
                P.selected_members(body, wanted, deadline)

    def test_unsafe_zip_entries_reject_even_when_not_selected(self):
        wanted = {"wanted.json": pin(b"{}")}
        link = zipfile.ZipInfo("unselected-link")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        bad_entries = [[("../bad", b"x")], [("/bad", b"x")], [("a//bad", b"x")], [(link, b"target")],
                       [("duplicate", b"1"), ("duplicate", b"2")], [("parent", b"x"), ("parent/child", b"x")]]
        for entries in bad_entries:
            with self.assertRaises(Exception):
                P.selected_members(archive([("wanted.json", b"{}")] + entries), wanted, P.T.Deadline())

    def test_unused_local_name_mismatch_and_eocd_count_attack_reject(self):
        data = bytearray(archive([("wanted.json", b"{}"), ("unused.json", b"{}")]))
        with zipfile.ZipFile(io.BytesIO(data)) as zipped:
            offset = zipped.getinfo("unused.json").header_offset + 30
        data[offset] = ord("X")
        with self.assertRaisesRegex(P.ProjectionError, "local member name"):
            P.selected_members(bytes(data), {"wanted.json": pin(b"{}")}, P.T.Deadline())
        data = bytearray(archive([("wanted.json", b"{}")]))
        eocd = data.rfind(b"PK\x05\x06")
        struct.pack_into("<HH", data, eocd + 8, 2001, 2001)
        with self.assertRaises(P.T.RestoreError):
            P.selected_members(bytes(data), {"wanted.json": pin(b"{}")}, P.T.Deadline())

    def test_zip_expansion_caps_and_descriptor_stream_are_checked(self):
        class Unseekable(io.BytesIO):
            def seekable(self):
                return False

            def seek(self, *_args):
                raise OSError("fixture stream is unseekable")

        stream = Unseekable()
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as zipped:
            zipped.writestr("wanted.json", b"{}")
        self.assertIn(b"PK\x07\x08", stream.getvalue())
        self.assertEqual(P.selected_members(stream.getvalue(), {"wanted.json": pin(b"{}")}, P.T.Deadline()), {"wanted.json": {}})
        with mock.patch.object(P.T, "MAX_FILE", 1), self.assertRaises(P.T.RestoreError):
            P.selected_members(stream.getvalue(), {"wanted.json": pin(b"{}")}, P.T.Deadline())

    def transport(self, data=b"synthetic authenticated archive", **changes):
        expected = {"id": 123, "name": "synthetic-artifact", **pin(data)}
        meta = {"id": 123, "name": expected["name"], "size_in_bytes": len(data), "digest": "sha256:" + expected["sha256"],
                "expired": False, "expires_at": "2099-01-01T00:00:00Z", "workflow_run": {"id": P.RUN, "head_sha": P.HEAD},
                "archive_download_url": P.T.API + "/actions/artifacts/123/zip"}
        meta.update(changes.get("metadata", {}))
        responses = [Response(P.json_bytes(meta)), Response(status=302, headers={"Location": changes.get("location", STORAGE)}),
                     Response(changes.get("body", data), headers=changes.get("headers"))]
        return expected, Opener(responses)

    def test_transport_authenticates_metadata_and_archive_without_forwarding_token(self):
        expected, opener = self.transport()
        data = P.fetch_archive(expected, "invented-token", P.T.Deadline(), opener=opener)
        self.assertEqual(P.digest(data), expected["sha256"])
        self.assertEqual(len(opener.calls), 3)
        self.assertIn("Authorization", opener.calls[0][1])
        self.assertIn("Authorization", opener.calls[1][1])
        self.assertNotIn("Authorization", opener.calls[2][1])
        self.assertTrue(all(response.closed for response in opener.responses))

    def test_wrong_artifact_run_head_digest_size_expiry_never_download(self):
        for mutation in ({"id": 124}, {"name": "other"}, {"size_in_bytes": 999}, {"digest": "sha256:" + "0" * 64},
                         {"workflow_run": {"id": P.RUN + 1, "head_sha": P.HEAD}}, {"workflow_run": {"id": P.RUN, "head_sha": "0" * 40}},
                         {"expired": True}, {"expires_at": "2000-01-01T00:00:00Z"}):
            expected, opener = self.transport(metadata=mutation)
            with self.assertRaises(P.ProjectionError):
                P.fetch_archive(expected, "invented-token", P.T.Deadline(), opener=opener)
            self.assertEqual(len(opener.calls), 1)

    def test_transport_rejects_changed_archive_truncation_oversize_encoding_and_redirect(self):
        for options in ({"body": b"changed authenticated archive!!"}, {"body": b"truncated"}, {"body": b"x" * 100},
                        {"headers": {"Content-Length": "1"}}, {"headers": {"Content-Encoding": "gzip"}},
                        {"location": "http://fixtures.blob.core.windows.net/bad"}, {"location": "https://evil.invalid/zip"}):
            expected, opener = self.transport(**options)
            with self.assertRaises((P.ProjectionError, P.T.RestoreError)):
                P.fetch_archive(expected, "invented-token", P.T.Deadline(), opener=opener)

    def end_to_end(self, **limits):
        report, evidence = fixtures()
        members = {name: P.json_bytes(value) for name, value in evidence.items()}
        manifest = {"schema": 1, "files": [{"path": name, **pin(content)} for name, content in members.items()]}
        reports = {P.REPORT: P.json_bytes(report), P.MANIFEST: P.json_bytes(manifest)}
        report_pins = {name: pin(value) for name, value in reports.items()}
        archives = {"reports": archive(reports.items()), "evidence": archive(members.items())}
        calls = []

        def fetch(expected, _token, _deadline):
            name = "reports" if expected["id"] == P.ARTIFACTS["reports"]["id"] else "evidence"
            calls.append(name)
            return archives[name]

        with mock.patch.object(P, "REPORT_PINS", report_pins), contextlib.ExitStack() as stack:
            for key, value in limits.items():
                stack.enter_context(mock.patch.object(P, key, value))
            receipt = P.run_projection(str(P.RUN), self.destination, self.root, "invented-token", P.T.Deadline(), fetch=fetch)
        return receipt, calls

    def test_end_to_end_persists_only_bounded_projection_and_hash_receipt(self):
        receipt, calls = self.end_to_end()
        self.assertEqual(calls, ["reports", "evidence"])
        self.assertEqual(sorted(os.listdir(self.destination)), ["projection.json.gz", "receipt.json"])
        data = pathlib.Path(self.destination, "projection.json.gz").read_bytes()
        raw = gzip.decompress(data)
        self.assertEqual((len(data), P.digest(data), len(raw), P.digest(raw)),
                         (receipt["gzipBytes"], receipt["gzipSha256"], receipt["jsonBytes"], receipt["jsonSha256"]))
        self.assertEqual(P.parse_json(raw)["coverage"]["gapCount"], 147)
        self.assertTrue(all(value is False for value in receipt["gates"].values()))

    def test_both_output_caps_fail_before_creating_destination(self):
        for limit in ({"MAX_OUTPUT": 1024}, {"MAX_GZIP": 8}):
            with self.assertRaisesRegex(P.ProjectionError, "cap exceeded"):
                self.end_to_end(**limit)
            self.assertFalse(os.path.lexists(self.destination))

    def test_foreign_run_output_or_symlink_reject_before_any_download(self):
        def no_fetch(*_args):
            self.fail("No download is authorized for an invalid input/destination")

        with self.assertRaises(P.ProjectionError):
            P.run_projection("1", self.destination, self.root, "invented-token", P.T.Deadline(), fetch=no_fetch)
        os.symlink(self.root, self.destination)
        with self.assertRaises(P.T.RestoreError):
            P.run_projection(str(P.RUN), self.destination, self.root, "invented-token", P.T.Deadline(), fetch=no_fetch)


if __name__ == "__main__":
    unittest.main()
