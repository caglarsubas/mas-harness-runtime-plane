"""The ag-ui adoption record and its checker (RUN-UI-ADOPT-PINS-001A).

Standard library only. It reads adoption/ag-ui/ and its own vectors, never the rest of the tree, and opens no socket.
Each refusing vector changes one thing in a copy and names the rule that has to refuse it.
"""

import contextlib
import copy
import datetime
import importlib.util
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
RECORD = ROOT / "adoption" / "ag-ui"
sys.dont_write_bytecode = True
_SPEC = importlib.util.spec_from_file_location("adoption_check", ROOT / "scripts" / "adoption_check.py")
checker = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(checker)

# The 22 pinned digests, by entry, written here a second time and not taken from the checker.
DIGESTS = {
    ("events.proto", "sha256"): "b311214f85c8c399d7ac90ba9e3cf64f78bc1c1557ab6c47f2536aa48540b9ab",
    ("events.proto", "gitBlobSha1"): "f8e9c63f11dbb7160f452e6a4e290933fd226b18",
    ("patch.proto", "sha256"): "a1aa17b357fe712b0a70569b03368cce00d8c8a1783a8aa97f7239aa9cb05fd1",
    ("patch.proto", "gitBlobSha1"): "bc2bff6fd97567975a32d2a54ed02dd9b1acda4e",
    ("types.proto", "sha256"): "aa3d5017168336e152300d4328162b5cd41dbab9efba92593c13b79b4d50bc6a",
    ("types.proto", "gitBlobSha1"): "46866cf9041f7ab528f4e9a01a5b7ae87361512c",
    ("@ag-ui/core", "sha256"): "2cd54a879083e0c351e8c38861b1d2e2b7355a5712b7128da690257c687dad19",
    ("@ag-ui/core", "integrity"):
        "sha512-Z/G3UXYRyZ/1LcOtCCf6RJiFPTjRqaNublW/kQ7wsfiP4Qw5oIVmvO6NkUQYoqCoMXuXggyD3MMH2Td5OVKECQ==",
    ("@ag-ui/proto", "sha256"): "f351b5f7ac651330d9e75c395f397540174f85a63fcfad33488dd949f3460501",
    ("@ag-ui/proto", "integrity"):
        "sha512-+OAa2w1ELijSwNgNGvMDCIx5rFO+1NQDpwzoq1oXwE4L0qWciZnhIisocVzAKjtH7Ac/ONSyYR1t4qG3kMzRkw==",
    ("@bufbuild/protobuf", "sha256"): "3a630d8050f699f16588c1286cc7f22a1c8e2610969f5be69bd3cf97967d92ab",
    ("@bufbuild/protobuf", "integrity"):
        "sha512-hcPkSz6D7MiTU/5VBBhK+kxaYDoOdQ6yJRFJ3kS8Nydp+VZXfg1vrpABKPNod8bXMufsVCmiUJVIKFzCzta4uw==",
    ("@copilotkit/react-core", "sha256"): "d6cc2aca286b88dbe5ec282a4614146c9b6803ba4ca4121c858093f6d3139f4c",
    ("@copilotkit/react-core", "integrity"):
        "sha512-bo7iI+SM+zr4q5wD5UACii35CWhCYkKijpsEZJ1ohvAgcHVyuybLSgW8kmUMhSf8q2rD4JKFRVGv71oHKTI7hg==",
    ("@copilotkit/react-ui", "sha256"): "f8925cfad4ec9241001ea876b52cdae228293d5f9e2b8508015ab7ff1eca03c0",
    ("@copilotkit/react-ui", "integrity"):
        "sha512-ucYnmIRji/1I+CLYE4qnk+DeSJC4x1O7+kJ9bAfpvPr1njzW6x5srNbz6IS946AnVDbxaip8aM7hNeXIOY1wJQ==",
    ("@protobuf-ts/protoc", "sha256"): "32e9679b37b45ab7fe59097d06fe39e094f72fba612449f622b3cf0826ba38d2",
    ("@protobuf-ts/protoc", "integrity"):
        "sha512-mUZJaV0daGO6HUX90o/atzQ6A7bbN2RSuHtdwo8SSF2Qoe3zHwa4IHyCN1evftTeHfLmdz+45qo47sL+5P8nyg==",
    ("20261121T040643Z.json", "sha256"): "d4007ca25279998ff87e3911a4388430a74d28822ec77d96eefcffc1c73c5bd4",
    ("20261121T040643Z.json", "resultSha256"): "25ba6aca1320c889c4f024d2c1dbe1c929279165644a85da81e317cbaa615176",
    ("proto-d540f593.json", "sha256"): "561e9dce0f1a6baa914369446c30968695577b6af1477b12b8a58d95b3c65e4e",
    ("proto-d540f593.json", "resultSha256"): "2fe99c3dcf0f2c72ea51baf696c3fd6393cc3e719a8e3573f0c9e167732c4128",
}
SIZES = {"@ag-ui/core": 193883, "@ag-ui/proto": 154826, "@bufbuild/protobuf": 254167, "@copilotkit/react-core": 2668439,
         "@copilotkit/react-ui": 422903, "@protobuf-ts/protoc": 6092, "events.proto": 27844, "patch.proto": 1580,
         "types.proto": 13078}
REASON = "fixes GHSA-aaaa-bbbb-cccc"


def places(lock):
    """(entry, field) -> (the object that holds it, its member) for each digest in a lock."""
    out = {}
    for entry in lock["entries"]:
        if entry["kind"] == "upstream-definitions":
            name, fields = entry["path"].rsplit("/", 1)[1], ("sha256", "gitBlobSha1")
        elif entry["kind"] == "npm-artifact":
            name, fields = entry["name"], ("sha256", "integrity")
        else:
            continue
        for field in fields:
            out[name, field] = (entry, field)
    for row in lock["manifests"]:
        name = row["object"].rsplit("/", 1)[1]
        out[name, "sha256"] = (row, "sha256")
        out[name, "resultSha256"] = (row["mirrorCheck"], "resultSha256")
    return out


class Case(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = checker.load(RECORD)

    def changed(self, change):
        files = copy.deepcopy(self.files)
        change(files)
        return files

    def refused(self, rule, change):
        with self.assertRaises(checker.Refused) as caught:
            checker.check(self.changed(change))
        self.assertEqual(str(caught.exception), rule)

    def entry(self, files, name):
        found = [e for e in files["lock.json"]["entries"]
                 if e.get("path", "").endswith("/" + name) or e.get("name") == name and e["kind"] == "npm-artifact"]
        self.assertEqual(len(found), 1)
        return found[0]

    def set(self, rule, name, field, value):
        with self.subTest(entry=name, field=field, value=value):
            self.refused(rule, lambda f: self.entry(f, name).__setitem__(field, value))


class RecordTest(Case):
    def test_the_record_holds(self):
        self.assertEqual(checker.check(self.files), {
            "component": "ag-ui", "upstreamDefinitions": 3, "npmArtifacts": 6, "peers": 5, "manifests": 2,
            "mirroredBytes": 3742812, "openReviews": 3})

    def test_the_command_prints_one_closed_line(self):
        for arguments, code, result in (([str(RECORD)], 0, "RECORD_HOLDS"), ([], 2, "USAGE"),
                                        (["/no/such/folder"], 1, "REFUSED")):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(checker.main(arguments), code)
            self.assertEqual(out.getvalue().count("\n"), 1)
            self.assertEqual(json.loads(out.getvalue())["result"], result)

    def test_the_quarantine_object(self):
        rule = self.files["lock.json"]["quarantine"]
        self.assertEqual(list(rule), ["minimumDays", "source", "decisionRef", "policyItem", "exemption"])
        self.assertIn(rule["source"], ("OWNER_DECISION", "POLICY_IN_FORCE"))
        self.assertIs(type(rule["minimumDays"]), int)
        self.assertGreater(rule["minimumDays"], 0)
        self.assertEqual(rule["policyItem"], "SUPPLY-QUARANTINE-001")
        self.assertEqual(rule["exemption"], {"kind": "SECURITY_UPDATE", "used": False})

    def test_exactly_the_pinned_digests(self):
        self.assertEqual(len(DIGESTS), 22)
        self.assertEqual({k: holder[field] for k, (holder, field) in places(self.files["lock.json"]).items()}, DIGESTS)
        self.assertEqual({name: self.entry(self.files, name)["size"] for name in SIZES}, SIZES)

    def test_one_component_written_out(self):
        self.assertIn({
            "type": "library", "bom-ref": "@protobuf-ts/protoc@2.11.1", "name": "@protobuf-ts/protoc", "version": "2.11.1",
            "hashes": [
                {"alg": "SHA-256", "content": "32e9679b37b45ab7fe59097d06fe39e094f72fba612449f622b3cf0826ba38d2"},
                {"alg": "SHA-512", "content": "994649695d1d6863ba1d45fdd28fdab7343a03b6db376452b87b5dc28f12485d"
                                              "90a1edf31f06b8207c823757af7ed4de1df2e6773fb8e6aa38eec2fee4ff27ca"}],
            "licenses": [{"expression": "Apache-2.0"}],
            "properties": [
                {"name": "planeon:size", "value": "6092"},
                {"name": "planeon:mirrorKey",
                 "value": "sha256/32e9679b37b45ab7fe59097d06fe39e094f72fba612449f622b3cf0826ba38d2"},
                {"name": "planeon:licenceBasis",
                 "value": "npm registry version metadata, license field; no licence file read or hashed"}],
            "purl": "pkg:npm/%40protobuf-ts/protoc@2.11.1"}, self.files["sbom.cdx.json"]["components"])


class LockRefusalTest(Case):
    def test_each_digest_counts(self):
        for (name, field), value in DIGESTS.items():
            other = value[:12] + ("0" if value[12] != "0" else "1") + value[13:]
            for bad in (value + "\n", other, value[:-1], value.upper(), None, 7):
                with self.subTest(entry=name, field=field, bad=bad), self.assertRaises(checker.Refused):
                    def change(files, bad=bad):
                        holder, member = places(files["lock.json"])[name, field]
                        holder[member] = bad
                        if member == "sha256" and "mirrorKey" in holder:
                            holder["mirrorKey"] = "sha256/" + str(bad)
                    checker.check(self.changed(change))

    def test_a_line_end_after_the_right_value(self):
        def add(key, member):
            def change(files):
                holder, field = places(files["lock.json"])[key]
                holder[member or field] += "\n"
            return change
        self.refused("SHA256_FORM", add(("events.proto", "sha256"), None))
        self.refused("SHA256_FORM", add(("@ag-ui/core", "sha256"), None))
        self.refused("SHA256_FORM", add(("proto-d540f593.json", "sha256"), None))
        self.refused("SHA256_FORM", add(("proto-d540f593.json", "resultSha256"), None))
        self.refused("BLOB_FORM", add(("types.proto", "gitBlobSha1"), None))
        self.refused("INTEGRITY_FORM", add(("@ag-ui/core", "integrity"), None))
        for key in (("types.proto", "sha256"), ("@ag-ui/core", "sha256"), ("proto-d540f593.json", "sha256")):
            self.refused("GENERATION_FORM", add(key, "generation"))

    def test_swapped_digests(self):
        for one, two in ((("events.proto", "sha256"), ("patch.proto", "sha256")),
                         (("events.proto", "gitBlobSha1"), ("types.proto", "gitBlobSha1")),
                         (("@ag-ui/core", "sha256"), ("@ag-ui/proto", "sha256")),
                         (("@ag-ui/core", "integrity"), ("@ag-ui/proto", "integrity")),
                         (("20261121T040643Z.json", "sha256"), ("proto-d540f593.json", "sha256")),
                         (("20261121T040643Z.json", "resultSha256"), ("proto-d540f593.json", "resultSha256"))):
            def swap(files):
                at = places(files["lock.json"])
                (a, f), (b, g) = at[one], at[two]
                a[f], b[g] = b[g], a[f]
                for holder in (a, b):
                    if "mirrorKey" in holder:
                        holder["mirrorKey"] = "sha256/" + holder["sha256"]
            with self.subTest(one=one), self.assertRaises(checker.Refused):
                checker.check(self.changed(swap))

    def test_closed_key_sets(self):
        for name, rule in (("@ag-ui/core", "NPM_KEYS"), ("events.proto", "UPSTREAM_KEYS")):
            self.set(rule, name, "note", "x")
            for field in ("sha256", "size", "mirrorKey", "generation", "licence"):
                with self.subTest(entry=name, missing=field):
                    self.refused(rule, lambda f: self.entry(f, name).pop(field))
        self.refused("UPSTREAM_KEYS", lambda f: self.entry(f, "events.proto").pop("gitBlobSha1"))
        self.refused("NPM_KEYS", lambda f: self.entry(f, "@ag-ui/core").pop("integrity"))
        self.refused("NPM_KEYS", lambda f: self.entry(f, "@ag-ui/core").pop("lifecycleScripts"))
        for field, value in (("version", "19.0.0"), ("sha256", "0" * 64), ("filename", "react.tgz"), ("mirrorKey", "sha256/x")):
            self.refused("PEER_KEYS", lambda f: f["lock.json"]["entries"][-1].__setitem__(field, value))
        self.refused("LOCK_KEYS", lambda f: f["lock.json"].__setitem__("note", "x"))
        self.refused("LOCK_KEYS", lambda f: f["lock.json"].pop("manifests"))
        self.refused("MANIFEST_KEYS", lambda f: f["lock.json"]["manifests"][0].pop("job"))
        self.refused("MANIFEST_KEYS", lambda f: f["lock.json"]["manifests"][0]["mirrorCheck"].pop("resultSha256"))
        self.refused("PEER_KEYS", lambda f: f["lock.json"]["entries"][-1]["declaredBy"].__setitem__("range", "x"))
        self.refused("PEER_KEYS", lambda f: f["lock.json"]["entries"][-1]["declaredBy"].pop("version"))
        self.refused("FINDING", lambda f: self.entry(f, "@ag-ui/proto")["definitionsFinding"].pop("tarballOtherCount"))
        self.refused("QUARANTINE_KEYS", lambda f: f["lock.json"]["quarantine"].__setitem__("note", "x"))
        self.refused("QUARANTINE_EXEMPTION", lambda f: f["lock.json"]["quarantine"]["exemption"].__setitem__("note", "x"))
        self.refused("QUARANTINE_EXEMPTION", lambda f: f["lock.json"]["quarantine"]["exemption"].pop("kind"))
        self.refused("KIND", lambda f: f["lock.json"]["entries"][0].__setitem__("kind", "server-side-reference"))
        self.refused("KIND", lambda f: f["lock.json"]["entries"].append("x"))

    def test_values_of_another_type(self):
        """Each is refused with its code; none ends in a stack trace."""
        for bad in (None, 7, [], {}):
            with self.subTest(bad=bad):
                self.refused("PEER_PIN", lambda f: f["lock.json"]["entries"][-1].__setitem__("name", bad))
                self.refused("PEER_PIN", lambda f: f["lock.json"]["entries"][-1]["declaredBy"].__setitem__("name", bad))
                self.refused("MANIFEST_PIN", lambda f: f["lock.json"]["manifests"][0].__setitem__("object", bad))
                self.refused("QUARANTINE_DECISION", lambda f: f["lock.json"]["quarantine"].__setitem__("decisionRef", bad))
        for member in ("manifests", "entries"):
            for bad in (None, 7, "x", {}):
                with self.subTest(member=member, bad=bad):
                    self.refused("LOCK_KEYS", lambda f: f["lock.json"].__setitem__(member, bad))

    def test_sizes(self):
        for name, size in SIZES.items():
            for bad in (True, str(size), float(size), None):
                self.set("SIZE_TYPE", name, "size", bad)
            self.set(("UPSTREAM" if name.endswith(".proto") else "NPM") + "_PIN_size", name, "size", size + 1)

    def test_other_number_types(self):
        for name in ("events.proto", "@ag-ui/core"):
            self.set("GENERATION_FORM", name, "generation", 1795264044963225)
        self.refused("GENERATION_FORM", lambda f: f["lock.json"]["manifests"][0].__setitem__("generation", 1795235498454905))
        for bad in (True, 14.0, "14"):
            self.refused("COUNT_TYPE", lambda f: self.entry(f, "@ag-ui/proto")["definitionsFinding"].__setitem__(
                "tarballOtherCount", bad))
        days = self.files["lock.json"]["quarantine"]["minimumDays"]
        for bad in (True, float(days), str(days), None):
            self.refused("MINIMUM_DAYS_TYPE", lambda f: f["lock.json"]["quarantine"].__setitem__("minimumDays", bad))
        for bad in (0, -days):
            self.refused("MINIMUM_DAYS", lambda f: f["lock.json"]["quarantine"].__setitem__("minimumDays", bad))

    def test_npm_values(self):
        name = "@ag-ui/core"
        for field, bad in (("version", "^1.0.4"), ("filename", "core.tgz"), ("uploadTime", "2026-11-05T13:32:59.966Z"),
                           ("licence", "Apache-2.0"), ("generation", "1795235495866578"), ("role", "records-only")):
            self.set("NPM_PIN_" + field, name, field, bad)
        self.set("NPM_PIN_role", "@ag-ui/proto", "role", "server-side-reference")
        self.set("NPM_PIN_fixed", name, "ecosystem", "pypi")
        self.set("NPM_PIN_fixed", name, "lifecycleScripts", ["postinstall"])
        self.set("FETCH_APPROVAL", name, "fetchApproval", "OWNER")
        self.set("MIRROR_KEY", name, "mirrorKey", "sha256/" + "0" * 64)
        self.set("NPM_NAME", name, "name", "@ag-ui/client")
        self.set("FINDING", name, "definitionsFinding", {})
        self.refused("FINDING", lambda f: self.entry(f, "@ag-ui/proto").pop("definitionsFinding"))
        self.refused("FINDING", lambda f: self.entry(f, "@ag-ui/proto")["definitionsFinding"].__setitem__("d", "pass"))
        self.refused("FINDING", lambda f: self.entry(f, "@ag-ui/proto")["definitionsFinding"].__setitem__(
            "tarballOtherCount", 15))

    def test_upstream_values(self):
        name = "events.proto"
        for field, bad in (("source", "npm"), ("repository", "ag-ui/ag-ui"), ("commit", "0" * 40)):
            self.set("UPSTREAM_PIN_fixed", name, field, bad)
        self.set("UPSTREAM_PIN_generation", name, "generation", "1795264044963226")
        self.set("UPSTREAM_PATH", name, "path", "sdks/typescript/packages/proto/src/proto/other.proto")
        self.set("READ_APPROVAL", name, "readApproval", "ORC-R05-SCOPE-R")
        self.set("UPSTREAM_LICENCE", name, "licence", "Apache-2.0")
        self.set("MIRROR_KEY", name, "mirrorKey", "0" * 64)
        self.set("TAG_WITHOUT_NPM_ENTRY", name, "tag", "@ag-ui/proto@1.0.5")
        self.set("UPSTREAM_PIN_fixed", name, "tag", "@ag-ui/core@1.0.4")
        self.refused("TAG_WITHOUT_NPM_ENTRY", lambda f: f["lock.json"]["entries"].remove(self.entry(f, "@ag-ui/proto")))
        for field, bad in (("treeTruncated", 0), ("commitRead", True), ("treesReplySha", "0" * 40), ("form", "json-schema")):
            self.refused("UPSTREAM_PIN_fixed", lambda f: self.entry(f, name)["definitionsForm"].__setitem__(field, bad))

    def test_peers(self):
        for field, bad in (("declaredRange", "*"), ("peer", 1), ("name", "vue"), ("ecosystem", "pypi"), ("fetchApproval", "x"),
                           ("declaredBy", {"name": "@copilotkit/react-ui", "version": "1.87.0"})):
            with self.subTest(field=field):
                self.refused("PEER_PIN", lambda f: f["lock.json"]["entries"][-1].__setitem__(field, bad))

    def test_the_number_of_entries(self):
        for at in (0, 3, 13):
            with self.subTest(at=at):
                self.refused("ENTRY_COUNT", lambda f: f["lock.json"]["entries"].pop(at))
                self.refused("ENTRY_COUNT", lambda f: f["lock.json"]["entries"].append(
                    copy.deepcopy(f["lock.json"]["entries"][at])))
        self.refused("MANIFEST_COUNT", lambda f: f["lock.json"]["manifests"].pop())
        self.refused("MANIFEST_COUNT", lambda f: f["lock.json"]["manifests"].append(
            copy.deepcopy(f["lock.json"]["manifests"][0])))
        self.refused("MANIFEST_PIN", lambda f: f["lock.json"]["manifests"][0].__setitem__("job", "r05uiadoptread1b"))

    def test_fixed_texts(self):
        self.refused("SCOPE", lambda f: f["lock.json"].__setitem__("scopeStatement", f["lock.json"]["scopeStatement"] + " "))
        self.refused("PINNED_AT", lambda f: f["lock.json"].__setitem__("pinnedAt", "2026-11-22T04:06:43Z"))
        for bad in (" ", "nobody decided this", self.files["lock.json"]["quarantine"]["decisionRef"] + "\n", "\ud800"):
            self.refused("QUARANTINE_DECISION", lambda f: f["lock.json"]["quarantine"].__setitem__("decisionRef", bad))
        for field, bad in (("source", "LANE"), ("source", "POLICY_IN_FORCE"), ("policyItem", "x"), ("policyItem", None)):
            self.refused("QUARANTINE_OBJECT", lambda f: f["lock.json"]["quarantine"].__setitem__(field, bad))
        self.refused("QUARANTINE_OBJECT", lambda f: f["lock.json"]["quarantine"]["exemption"].__setitem__("kind", "OTHER"))


class ReleaseAgeTest(Case):
    def longer(self, files):
        """One day more than the youngest entry is old, counted from the record's own object and times."""
        lock = files["lock.json"]
        youngest = max(e["uploadTime"] for e in lock["entries"] if "uploadTime" in e)
        age = datetime.datetime.fromisoformat(lock["pinnedAt"][:-1]) - datetime.datetime.fromisoformat(youngest[:-1])
        self.assertGreaterEqual(age, datetime.timedelta(days=lock["quarantine"]["minimumDays"]))
        lock["quarantine"]["minimumDays"] = age.days + 1
        return [e for e in lock["entries"] if e.get("uploadTime", "") >= youngest[:10]]

    def exempted(self, files, value):
        for entry in self.longer(files):
            entry["exemption"] = copy.deepcopy(value)
        files["lock.json"]["quarantine"]["exemption"]["used"] = True

    def test_a_young_entry(self):
        self.refused("RELEASE_AGE", self.longer)
        self.refused("RELEASE_AGE", lambda f: f["lock.json"]["quarantine"].__setitem__("minimumDays", 10 ** 12))

    def test_the_last_moment(self):
        days = self.files["lock.json"]["quarantine"]["minimumDays"]
        limit = datetime.datetime(2026, 11, 21) - datetime.timedelta(days=days)
        for more, holds in ((-1, True), (0, True), (1, False)):
            uploaded = (limit + datetime.timedelta(milliseconds=more)).isoformat(timespec="milliseconds") + "Z"
            self.assertIs(checker.old_enough(uploaded, days, "2026-11-21T00:00:00Z"), holds, uploaded)
        for bad in ("2026-11-21T00:00:00Z\n", "2026-11-21 00:00:00Z", "2026-13-21T00:00:00Z", None):
            with self.assertRaisesRegex(checker.Refused, "^TIME$"):
                checker.moment(bad, "TIME")

    def test_a_definition_is_as_old_as_its_npm_entry(self):
        """The .proto files are too young with @ag-ui/proto, and its exemption is not theirs."""
        def change(files, with_definitions):
            lock = files["lock.json"]
            uploaded = datetime.datetime.fromisoformat(self.entry(files, "@ag-ui/proto")["uploadTime"][:-1])
            days = (datetime.datetime.fromisoformat(lock["pinnedAt"][:-1]) - uploaded).days + 1
            lock["quarantine"]["minimumDays"] = days
            lock["quarantine"]["exemption"]["used"] = True
            for entry in lock["entries"]:
                if entry["kind"] == "npm-artifact" or with_definitions and entry["kind"] == "upstream-definitions":
                    entry["exemption"] = {"kind": "SECURITY_UPDATE", "used": True, "reason": REASON}
        self.refused("RELEASE_AGE", lambda f: change(f, False))
        checker.lock(self.changed(lambda f: change(f, True))["lock.json"])

    def test_an_exemption_with_its_reason(self):
        files = self.changed(lambda f: self.exempted(f, {"kind": "SECURITY_UPDATE", "used": True, "reason": REASON}))
        files["review.json"]["releaseAge"] = checker.ages_from(files["lock.json"])
        checker.check(files)
        self.assertEqual(sum(r["state"] == "EXEMPT_SECURITY_UPDATE" for r in files["review.json"]["releaseAge"]), 2)

    def test_an_exemption_without_one(self):
        good = {"kind": "SECURITY_UPDATE", "used": True, "reason": REASON}
        for change, rule in (({"reason": ""}, "EXEMPTION_REASON"), ({"reason": "urgent"}, "EXEMPTION_REASON"),
                             ({"used": 1}, "EXEMPTION"), ({"used": False}, "EXEMPTION"), ({"kind": "OTHER"}, "EXEMPTION"),
                             ({"note": "x"}, "EXEMPTION"), ({"reason": REASON + ", see telemetry.vendor.co"}, "HOSTED_NAME")):
            with self.subTest(change=change):
                def exempted(files):
                    self.exempted(files, {**good, **change})
                    files["review.json"]["releaseAge"] = checker.ages_from(files["lock.json"])
                self.refused(rule, exempted)

    def test_the_flag_above_follows_the_entries(self):
        good = {"kind": "SECURITY_UPDATE", "used": True, "reason": REASON}
        self.refused("EXEMPTION_USED", lambda f: f["lock.json"]["quarantine"]["exemption"].__setitem__("used", True))
        self.refused("EXEMPTION_USED", lambda f: self.entry(f, "@ag-ui/core").__setitem__("exemption", good))
        self.refused("QUARANTINE_EXEMPTION", lambda f: f["lock.json"]["quarantine"]["exemption"].__setitem__("used", 0))


class OtherFilesTest(Case):
    def test_the_sbom_in_both_directions(self):
        parts = lambda f: f["sbom.cdx.json"]["components"]  # noqa: E731
        self.refused("SBOM", lambda f: parts(f).pop())
        self.refused("SBOM", lambda f: parts(f).append({"type": "library", "name": "left-pad", "version": "1.3.0"}))
        self.refused("SBOM", lambda f: parts(f)[0]["hashes"][0].__setitem__("content", "0" * 64))
        self.refused("SBOM", lambda f: f["sbom.cdx.json"].__setitem__("version", True))

    def test_licences_and_notice(self):
        self.refused("LICENCES", lambda f: f["licences.json"]["entries"].pop())
        self.refused("LICENCES", lambda f: f["licences.json"]["entries"][0].__setitem__("basis", "LICENSE read"))
        self.refused("LICENCES", lambda f: f["licences.json"]["duties"].pop("MIT"))
        self.refused("NOTICE", lambda f: f.__setitem__("NOTICE", f["NOTICE"].replace("@ag-ui/core@1.0.4: MIT", "@ag-ui/core@1.0.4")))
        for more in ("- left-pad@1.3.0: MIT\n", "* left-pad@1.3.0: MIT\n", "\n"):
            self.refused("NOTICE", lambda f: f.__setitem__("NOTICE", f["NOTICE"] + more))
        self.refused("NOTICE", lambda f: f.__setitem__("NOTICE", f["NOTICE"].replace("of these parts was read", "was missing")))
        for licence in ("GPL-3.0-only", "MIT AND LGPL-3.0-only", "MIT OR Apache-2.0", ""):
            with self.assertRaises(checker.Refused):
                checker.terms_of(licence)

    def test_what_is_open_stays_open(self):
        rows = lambda f: f["review.json"]["open"]  # noqa: E731
        for at in range(3):
            for state in ("PASS", "CLOSED", None):
                self.refused("OPEN_REVIEWS", lambda f: rows(f)[at].__setitem__("state", state))
            self.refused("OPEN_REVIEWS", lambda f: rows(f).pop(at))
            for reason in (" ", "Checked: PASS, no known vulnerability", "see telemetry.vendor.co", None):
                self.refused("OPEN_REVIEWS", lambda f: rows(f)[at].__setitem__("reason", reason))
            self.refused("OPEN_REVIEWS", lambda f: rows(f)[at].__setitem__("result", "PASS"))
            self.refused("OPEN_REVIEWS", lambda f: rows(f).append(copy.deepcopy(rows(f)[at])))
        self.refused("REVIEW_AGE", lambda f: f["review.json"].__setitem__("pinnedAt", "2026-11-22T04:06:43Z"))
        self.refused("REVIEW_GATES", lambda f: f["review.json"]["gates"].__setitem__("G2", "CLAIMED"))
        self.refused("REVIEW_STATE", lambda f: f["review.json"].__setitem__("evidenceState", "ENVIRONMENT_QUALIFIED"))
        self.refused("REVIEW_LICENCE_FILE", lambda f: f["review.json"].__setitem__("licenceFileAtCommit", "READ"))
        self.refused("REVIEW_AGE", lambda f: f["review.json"]["releaseAge"].pop())
        self.refused("REVIEW_KEYS", lambda f: f["review.json"].__setitem__("note", "x"))

    def test_readme_and_hosted_names(self):
        self.refused("README_SCOPE", lambda f: f.__setitem__("README.md", f["README.md"].replace("not a gap", "no gap")))
        for text in ("https://registry/x", "see www.example", "fonts.example.com", "telemetry.vendor.co", "10.1.2.3:8080",
                     "b\u00fccher.example"):
            with self.subTest(text=text):
                self.refused("HOSTED_NAME", lambda f: f.__setitem__("README.md", f["README.md"] + " " + text))


class FilesTest(Case):
    def test_the_folder_holds_these_files_alone(self):
        for change in ("nothing", "one more", "one less", "a link", "a folder"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as place:
                folder = Path(place) / "ag-ui"
                folder.mkdir()
                for name in checker.FILES:
                    (folder / name).write_bytes((RECORD / name).read_bytes())
                if change == "one more":
                    (folder / "events.proto").write_text("x", encoding="utf-8")
                elif change != "nothing":
                    (folder / "NOTICE").unlink()
                if change == "a link":
                    (folder / "NOTICE").symlink_to(RECORD / "NOTICE")
                elif change == "a folder":
                    (folder / "NOTICE").mkdir()
                if change == "nothing":
                    self.assertEqual(checker.load(folder), self.files)
                    continue
                with self.assertRaisesRegex(checker.Refused, "^FILES$"):
                    checker.load(folder)

    def test_what_cannot_be_read(self):
        """One closed line, without the path."""
        def said(rule, folder):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(checker.main([str(folder)]), 1)
            self.assertEqual((json.loads(out.getvalue()), err.getvalue()), ({"result": "REFUSED", "rule": rule}, ""))
        no = PermissionError(13, "no", "/a/path")
        for method in ("iterdir", "read_bytes"):
            with self.subTest(method=method), mock.patch.object(Path, method, side_effect=no):
                said("FILES", RECORD)
        for name in ("NOTICE", "README.md"):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as place:
                for other in checker.FILES:
                    (Path(place) / other).write_bytes((RECORD / other).read_bytes())
                (Path(place) / name).write_bytes(b"\xff")
                said("TEXT_FORM", place)

    def test_json_is_read_strictly(self):
        for data, rule in ((b'{"a": 1, "a": 1}', "JSON_MEMBER_TWICE"), (b'{"a": {"b": 1, "b": 2}}', "JSON_MEMBER_TWICE"),
                           (b'{"a": NaN}', "JSON_FORM"), (b"{", "JSON_FORM"), (b'"\xff"', "JSON_FORM"),
                           (b"[" * 10 ** 5, "JSON_FORM")):
            with self.subTest(data=data[:20]), self.assertRaisesRegex(checker.Refused, f"^{rule}$"):
                checker.parse(data)
        self.assertIs(type(checker.parse(b"154826.0")), float)
        self.assertIs(type(checker.parse(b"154826e0")), float)


if __name__ == "__main__":
    unittest.main()
