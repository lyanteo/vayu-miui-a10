"""Project only the authenticated, retained ELF gaps from run 48609271085."""

import collections
import contextlib
import datetime
import gzip
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import struct
import sys
import time
import urllib.request
import zipfile

sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("selinux_source_transport", pathlib.Path(__file__).with_name("restore-source.py"))
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)

RUN = 48609271085
HEAD = "db8d4ab05b393230fbdeae73fd7c840baed4c10a"
ARTIFACTS = {
    "reports": {"id": 16435966140, "name": "vayu-a10-selinux-q-platform-build-reports", "bytes": 145938,
                "sha256": "1396cb7193d40d1e576d5676954c748c8b7098c17bf901348d759f6b0c4da9e0"},
    "evidence": {"id": 16434597392, "name": "vayu-a10-selinux-q-platform-build-evidence", "bytes": 4900206,
                 "sha256": "4ccb195edf0d1d328ff04a5b92cf4335bf2ff88eca1d1c624bd829b4f495a822"},
}
REPORT = "selinux-q-platform-build.json"
MANIFEST = "output-manifest.json"
REPORT_PINS = {
    REPORT: {"bytes": 119462, "sha256": "a840c4bedec6dc62d3d80c6e9f1863b7f86076d42ad104dc442064c62d4a86df"},
    MANIFEST: {"bytes": 187648, "sha256": "743ab2afe87e46bc036618c5853473ea62ad1de8aca1b707fac89d89878fc763"},
}
LANES = (("arm64-v8a", "ELF64-machine183", 15, 16), ("armeabi-v7a", "ELF32-machine40", 59, 57))
MEMBERS = tuple(f"elf-evidence/{abi}/{role}.json" for abi, _, _, _ in LANES for role in ("original", "donor"))
MAX_SELECTED = 8 * 1024 * 1024
MAX_OUTPUT = 2 * 1024 * 1024
MAX_GZIP = 512 * 1024
SYMBOL_FIELDS = ("index", "name", "version", "provider", "default", "binding", "type", "visibility", "size", "section", "value")
GATES = dict.fromkeys(("compatibilityValidated", "dynamicAbiChecksPassedBothAbis", "policyLoadValidated",
                      "readyToPackage", "readyToFlash", "deviceBootTested", "androidElfExecuted",
                      "phonePartitionsWritten", "historicalNeverallowSolved"), False)


class ProjectionError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ProjectionError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode() + b"\n"


def parse_json(data):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "Duplicate JSON key")
            result[key] = value
        return result

    def constant(_value):
        raise ProjectionError("Non-finite JSON number")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError):
        raise ProjectionError("Invalid or truncated JSON") from None


def bound_json(value, cap):
    data = json_bytes(value)
    require(len(data) <= cap, "Projection output cap exceeded; truncation is forbidden")
    return data


def validate_metadata(meta, pin, now):
    require(isinstance(meta, dict), "Artifact metadata is not an object")
    run = meta.get("workflow_run", {})
    require(isinstance(run, dict) and type(run.get("id")) is int and run["id"] == RUN
            and run.get("head_sha") == HEAD, "Artifact run/source head differs")
    require(type(meta.get("id")) is int and meta["id"] == pin["id"] and meta.get("name") == pin["name"]
            and type(meta.get("size_in_bytes")) is int and meta["size_in_bytes"] == pin["bytes"]
            and meta.get("digest") == "sha256:" + pin["sha256"] and meta.get("expired") is False
            and meta.get("archive_download_url") == f'{T.API}/actions/artifacts/{pin["id"]}/zip',
            "Artifact identity, digest, length or expiry differs")
    try:
        expiry = meta["expires_at"]
        require(isinstance(expiry, str) and expiry.endswith("Z"), "Invalid artifact expiry")
        expires = datetime.datetime.fromisoformat(expiry[:-1] + "+00:00").timestamp()
    except (KeyError, ValueError, OverflowError):
        raise ProjectionError("Invalid artifact expiry") from None
    require(expires > now, "Artifact expired")


def fetch_archive(pin, token, deadline, *, opener=None, now=time.time):
    require(isinstance(token, str) and token and all(33 <= ord(c) <= 126 for c in token), "Token absent or invalid")
    opener = opener or urllib.request.build_opener(T.NoRedirect())
    headers = {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "Accept-Encoding": "identity",
               "User-Agent": "vayu-selinux-existing-evidence"}
    url = f'{T.API}/actions/artifacts/{pin["id"]}'
    with contextlib.closing(T.request(opener, url, headers, deadline)) as response:
        require(response.status == 200, "Artifact metadata HTTP status differs")
        body = io.BytesIO()
        T.copy_bounded(response, body, 32768, deadline)
        meta = parse_json(body.getvalue())
    validate_metadata(meta, pin, now())
    with contextlib.closing(T.request(opener, meta["archive_download_url"], headers, deadline)) as response:
        require(response.status == 302, "Artifact download requires one storage redirect")
        location = T.archive_redirect(response.headers.get("Location"))
    # Do not forward API credentials to the signed storage URL; no redirect/retry there.
    with contextlib.closing(T.request(opener, location, {"Accept-Encoding": "identity"}, deadline)) as response:
        require(response.status == 200, "Artifact storage HTTP status differs")
        body = io.BytesIO()
        T.copy_bounded(response, body, pin["bytes"], deadline, pin["bytes"])
    data = body.getvalue()
    require(digest(data) == pin["sha256"], "Artifact archive SHA-256 differs")
    validate_metadata(meta, pin, now())
    return data


def local_zip_records(data, zipped, members):
    """Check unused members too; nothing from the archive is executed or extracted."""
    ordered = sorted(members, key=lambda info: info.header_offset)
    require(ordered[0].header_offset == 0, "ZIP prepended data differs")
    for ordinal, info in enumerate(ordered):
        start = info.header_offset
        end = ordered[ordinal + 1].header_offset if ordinal + 1 < len(ordered) else zipped.start_dir
        require(0 <= start <= end - 30 <= len(data), "ZIP local record bounds differ")
        signature, version, flags, method, _, _, crc, packed, expanded, names, extras = struct.unpack_from("<4s5H3I2H", data, start)
        require(signature == b"PK\x03\x04" and version < 45 and flags == info.flag_bits and not flags & ~0x80e
                and method == info.compress_type, "ZIP local header identity differs")
        body = start + 30 + names + extras
        require(body <= end and data[start + 30:start + 30 + names] == info.filename.encode("ascii"),
                "ZIP local member name differs")
        extra = start + 30 + names
        while extra < body:
            require(extra <= body - 4, "ZIP extra record is truncated")
            kind, size = struct.unpack_from("<HH", data, extra)
            require(kind != 1 and extra + 4 + size <= body, "ZIP64 or truncated ZIP extra record")
            extra += 4 + size
        tail = body + info.compress_size
        require(tail <= end, "ZIP compressed member ranges overlap")
        if flags & 8:
            require(end - tail in (12, 16), "ZIP data descriptor bounds differ")
            if end - tail == 16:
                require(data[tail:tail + 4] == b"PK\x07\x08", "ZIP data descriptor signature differs")
                tail += 4
            require(struct.unpack_from("<3I", data, tail) == (info.CRC, info.compress_size, info.file_size),
                    "ZIP data descriptor differs")
        else:
            require(tail == end and (crc, packed, expanded) == (info.CRC, info.compress_size, info.file_size),
                    "ZIP local sizes/CRC differ")


def selected_members(data, wanted, deadline):
    archive = io.BytesIO(data)
    count = T.zip_entry_count(archive)
    with zipfile.ZipFile(archive) as zipped:
        members = T.archive_members(zipped, count, deadline)
        local_zip_records(data, zipped, members)
        by_name = {info.filename: info for info in members if not info.is_dir()}
        require(set(wanted) <= set(by_name), "Required retained member is missing")
        require(sum(pin["bytes"] for pin in wanted.values()) <= MAX_SELECTED, "Selected input byte cap exceeded")
        result = {}
        for name, pin in wanted.items():
            info = by_name[name]
            require(info.file_size == pin["bytes"], "Retained member length differs")
            with zipped.open(info) as source:
                chunks, total = [], 0
                while True:
                    deadline.remaining()
                    chunk = source.read(min(65536, pin["bytes"] + 1 - total))
                    if not chunk:
                        break
                    total += len(chunk)
                    require(total <= pin["bytes"], "Retained member expansion exceeds bound")
                    chunks.append(chunk)
            content = b"".join(chunks)
            require(len(content) == pin["bytes"] and digest(content) == pin["sha256"], "Retained member content differs")
            result[name] = parse_json(content)
    return result


def manifest_pins(manifest):
    require(isinstance(manifest, dict) and manifest.get("schema") == 1
            and isinstance(manifest.get("files"), list) and 0 < len(manifest["files"]) <= 6000, "Manifest schema differs")
    result = {}
    for record in manifest["files"]:
        require(isinstance(record, dict) and set(record) == {"path", "bytes", "sha256"}, "Manifest record differs")
        name = record["path"]
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_.+@/-]{1,512}", name)
                and not any(part in ("", ".", "..") for part in name.split("/")) and name not in result,
                "Unsafe or duplicate manifest member")
        require(type(record["bytes"]) is int and 0 <= record["bytes"] <= 64 * 1024 * 1024
                and isinstance(record["sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]), "Manifest pin differs")
        result[name] = {key: record[key] for key in ("bytes", "sha256")}
    require(set(MEMBERS) <= set(result), "Manifest does not bind all four required ELF evidence files")
    return result


def project(report, evidence):
    require(report.get("run") == str(RUN) and report.get("status") == "complete-q-libselinux-lane-blocked"
            and all(report.get(key) is False for key in ("dynamicAbiChecksPassedBothAbis", "policyLoadValidated",
                                                        "readyToPackage", "readyToFlash", "deviceBootTested")), "Source report state differs")
    require(report.get("historical") == {"neverallowStatementsInStock": 5350, "neverallowConflictChecks": 16,
                                        "conflictingCandidateAllows": 8, "unresolved": True}, "Historical neverallow facts differ")
    libraries, symbols, unsupported, closures = [], [], [], []
    lib_ids, symbol_ids, detail_ids = {}, {}, {}

    def library_id(lib):
        key = (lib["abi"], lib["soname"], lib["sha256"])
        if key not in lib_ids:
            identity = len(libraries)
            lib_ids[key] = identity
            libraries.append({key: lib[key] for key in ("abi", "soname", "sha256", "bytes", "needed", "cache", "source") if key in lib})
        return lib_ids[key]

    def symbol_id(lib, direction, symbol):
        require(set(symbol) == set(SYMBOL_FIELDS), "Retained symbol fields differ")
        require(type(symbol["index"]) is int and symbol["index"] > 0
                and all(type(symbol[key]) is int and 0 <= symbol[key] <= T.MAX_SAFE_INTEGER for key in ("size", "section", "value"))
                and type(symbol["default"]) is bool, "Retained symbol scalar differs")
        identity = library_id(lib)
        key = (identity, direction, symbol["index"])
        row = [identity, direction] + [symbol[field] for field in SYMBOL_FIELDS]
        if key not in symbol_ids:
            symbol_ids[key] = len(symbols)
            symbols.append(row)
        require(symbols[symbol_ids[key]] == row, "Conflicting retained symbol index")
        return symbol_ids[key]

    def details_id(lib, details):
        identity = library_id(lib)
        require(details == lib["unsupported"], "Unsupported gap details differ from provider evidence")
        if identity not in detail_ids:
            records, reasons, unmatched = [], collections.Counter(), 0
            for detail in details:
                require(isinstance(detail, dict) and set(detail) == {"name", "reason"}, "Unsupported detail fields differ")
                refs = [symbol_id(lib, direction, row) for direction in ("imports", "exports")
                        for row in lib[direction] if row["name"] == detail["name"]]
                records.append([detail["name"], detail["reason"], refs])
                reasons[detail["reason"]] += 1
                unmatched += not refs
            detail_ids[identity] = len(unsupported)
            unsupported.append({"library": identity, "detailCount": len(details), "reasonCounts": dict(reasons),
                                "details": records, "detailsWithoutRetainedSymbolRow": unmatched})
        return detail_ids[identity]

    for abi, abi_key, original_count, donor_count in LANES:
        donor = evidence[f"elf-evidence/{abi}/donor.json"]
        original = evidence[f"elf-evidence/{abi}/original.json"]
        provided = donor["providers"]
        expected = report["donor"][abi_key]
        require(len(provided) == len(expected["providers"]) == 10, "Provider inventory coverage differs")
        by_name = {lib["soname"]: lib for lib in provided}
        require(len(by_name) == len(provided), "Duplicate provider SONAME")
        for item in expected["providers"]:
            lib = by_name.get(item["soname"], {})
            require(lib.get("abi") == abi_key and all(lib.get(key) == value for key, value in item.items()), "Provider identity differs from source report")
        require(donor["libselinux"] == by_name["libselinux.so"], "Donor root differs from provider inventory")
        checks = [row for row in report["inspected"] if row["abi"] == abi and row["variant"] == "original"]
        require(len(checks) == 1, "Original source report coverage differs")
        check = checks[0]
        root = original["elf"]
        require(root["abi"] == abi_key and all(root[key] == check[key] for key in ("sha256", "bytes", "soname", "needed")), "Compiled original identity differs")
        for role, root, closure, count in (("original", root, original["closure"], original_count),
                                          ("donor", donor["libselinux"], donor["closure"], donor_count)):
            require(closure["abi"] == abi_key and closure["passed"] is False and closure["weakImportsRequired"] is True
                    and len(closure["gaps"]) == count, "Retained closure gap coverage differs")
            if role == "original":
                summary = check["dependencyClosure"]
                require(summary["gapCount"] == count and closure["checkedImports"] == summary["checkedImports"], "Original summary counts differ")
                require(len(summary["gaps"]) == min(32, count), "Original summary prefix length differs")
                for gap, prior in zip(closure["gaps"], summary["gaps"]):
                    require(all(gap.get(key) == value for key, value in prior.items() if key != "detailsCount")
                            and prior["detailsCount"] == len(gap.get("details", [])), "Original summary gap prefix differs")
            else:
                require(expected["closureGapCount"] == count and expected["closurePassed"] is False, "Donor summary counts differ")
            available = {**by_name, root["soname"]: root}
            order, pending = [], [root["soname"]]
            while pending:
                name = pending.pop(0)
                if name in order:
                    continue
                require(name in available, "Retained closure provider missing")
                order.append(name)
                pending.extend(available[name]["needed"])
            require(order == closure["providerOrder"] and closure["checkedImports"] == sum(len(available[name]["imports"]) for name in order), "Closure order/import coverage differs")
            selected = [available[name] for name in order]
            gaps = []
            for gap in closure["gaps"]:
                require(gap["abi"] == abi_key and gap["requester"] in available, "Gap requester/ABI differs")
                requester = available[gap["requester"]]
                projected = dict(gap)
                projected["requesterLibrary"] = library_id(requester)
                if gap["reason"] == "unsupported-elf-obligations":
                    require(isinstance(gap.get("details"), list) and gap["details"], "Unsupported gap details missing")
                    projected.pop("details")
                    projected["detailsRef"] = details_id(requester, gap["details"])
                elif "name" in gap:
                    requests = [row for row in requester["imports"] if all(row.get(key) == gap[key] for key in ("name", "version", "provider", "binding", "type", "size") if key in gap)]
                    projected["requestSymbols"] = [symbol_id(requester, "imports", row) for row in requests]
                    candidates, matches = [], 0
                    for lib in selected:
                        for row in lib["exports"]:
                            if row["name"] != gap["name"]:
                                continue
                            provider_match = not gap.get("provider") or lib["soname"] == gap["provider"]
                            version_match = row["version"] == gap["version"] if gap.get("version") else not row["version"] or row["default"]
                            candidates.append({"symbol": symbol_id(lib, "exports", row), "providerMatches": bool(provider_match), "versionMatches": bool(version_match)})
                            matches += bool(provider_match and version_match)
                    projected["candidates"] = candidates
                    projected["modeledMatchCount"] = matches
                    if gap["reason"] not in ("missing-provider", "ambiguous-provider"):
                        require(requests, "Gap has no matching retained import row")
                    if gap["reason"] == "ambiguous-symbol-provider":
                        require(matches > 1, "Ambiguous gap candidate coverage differs")
                    elif gap["reason"] == "missing-symbol":
                        require(matches == 0, "Missing-symbol gap candidate coverage differs")
                gaps.append(projected)
            closures.append({"abi": abi_key, "variant": role, "providerOrder": [library_id(lib) for lib in selected],
                             "providerOrderIsRuntimeLookupProof": False, "checkedImports": closure["checkedImports"],
                             "weakImportsRequired": True, "gapCount": count, "projectedGapCount": len(gaps),
                             "unsupportedDetailCount": sum(len(g.get("details", [])) for g in closure["gaps"]),
                             "omittedGapCount": 0, "reasonCounts": dict(collections.Counter(g["reason"] for g in gaps)), "gaps": gaps})
    return {"schema": 1, "status": "complete-existing-gap-projection", "sourceRun": str(RUN), "sourceHead": HEAD,
            "scope": "Retained static checker facts only; no compatibility, resolver, namespace or runtime validation",
            "gates": GATES, "historical": report["historical"], "libraries": libraries,
            "symbolColumns": ["library", "direction"] + list(SYMBOL_FIELDS), "symbols": symbols,
            "unsupportedDetailColumns": ["name", "reason", "symbolRefs"], "unsupportedDetails": unsupported,
            "referenceFormat": "Integer references index the named arrays. detailsRef retains every original name/reason detail; symbolRefs retains every same-name import/export row present in that provider's evidence.",
            "closures": closures,
            "coverage": {"closureCount": len(closures), "gapCount": sum(c["gapCount"] for c in closures),
                         "omittedGapCount": 0, "uniqueUnsupportedDetails": sum(g["detailCount"] for g in unsupported),
                         "omittedUnsupportedDetails": 0, "detailsWithoutRetainedSymbolRow": sum(g["detailsWithoutRetainedSymbolRow"] for g in unsupported)},
            "bounds": {"archiveEntries": T.MAX_ENTRIES, "archiveExpandedBytes": T.MAX_EXPANDED,
                       "archiveMemberBytes": T.MAX_FILE, "selectedBytes": MAX_SELECTED,
                       "outputBytes": MAX_OUTPUT, "gzipBytes": MAX_GZIP, "truncationAllowed": False}}


def run_projection(run_value, destination, approved_root, token, deadline, *, fetch=fetch_archive):
    require(run_value == str(RUN), "Only existing source run 48609271085 is supported")
    T.destination_path(destination, approved_root)
    reports = selected_members(fetch(ARTIFACTS["reports"], token, deadline), REPORT_PINS, deadline)
    pins = manifest_pins(reports[MANIFEST])
    evidence = selected_members(fetch(ARTIFACTS["evidence"], token, deadline), {name: pins[name] for name in MEMBERS}, deadline)
    require(sum(pin["bytes"] for pin in REPORT_PINS.values()) + sum(pins[name]["bytes"] for name in MEMBERS) <= MAX_SELECTED, "Combined selected input cap exceeded")
    result = project(reports[REPORT], evidence)
    result["authenticatedInputs"] = {"artifacts": ARTIFACTS, "reports": REPORT_PINS,
                                     "members": {name: pins[name] for name in MEMBERS}, "fullOutputTreeVerified": False}
    data = bound_json(result, MAX_OUTPUT)
    compressed = gzip.compress(data, compresslevel=9, mtime=0)
    require(len(compressed) <= MAX_GZIP, "Compressed projection cap exceeded; truncation is forbidden")
    receipt = {"schema": 1, "sourceRun": str(RUN), "sourceHead": HEAD, "status": result["status"],
               "jsonBytes": len(data), "jsonSha256": digest(data), "gzipBytes": len(compressed), "gzipSha256": digest(compressed),
               "coverage": result["coverage"], "gates": GATES, "historical": result["historical"]}
    receipt_bytes = bound_json(receipt, 4096)
    # The only persisted products are the bounded projection and receipt, after all checks.
    T.destination_path(destination, approved_root)
    os.mkdir(destination, 0o700)
    for name, content in (("projection.json.gz", compressed), ("receipt.json", receipt_bytes)):
        T.canonical_directory(destination)
        descriptor = os.open(os.path.join(destination, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(descriptor, "wb") as target:
            target.write(content)
    return receipt


def main():
    T.require_hosted(os.environ)
    with T.restore_alarm() as deadline:
        receipt = run_projection(os.environ.get("SOURCE_RUN"), os.environ.get("PROJECTION_DIR"),
                                 os.environ.get("RUNNER_TEMP"), os.environ.get("GITHUB_TOKEN"), deadline)
    print(json.dumps({"sourceRun": receipt["sourceRun"], "status": receipt["status"], "gzipBytes": receipt["gzipBytes"],
                      "coverage": receipt["coverage"]}, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # HTTP/ZIP exceptions may embed tokens, signed URLs or untrusted member names.
        message = str(error) if isinstance(error, (ProjectionError, T.RestoreError)) else type(error).__name__
        print("Existing SELinux evidence projection failed: " + message, file=sys.stderr)
        sys.exit(1)
