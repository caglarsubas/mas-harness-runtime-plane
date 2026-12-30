"""Offline check of the ag-ui adoption record (RUN-UI-ADOPT-PINS-001A): python3 -I -B scripts/adoption_check.py adoption/ag-ui

Standard library only. It reads the six files of that folder and nothing else, writes nothing and opens no socket. It prints
one closed line: the counts of a good record, or the code of the first rule that a record breaks.

All of the record is compared with pins or with what the lock wants, but for minimumDays and two texts: README.md, of which only
the scope statement is compared, and the reason of an exemption. In these texts it refuses "://" and each dotted name or number that is not
in KNOWN_DOTTED. It cannot see a host that is named without a dot, nor whether the README's other sentences are true.
"""

import base64
import datetime
import hashlib
import json
import re
import sys
from pathlib import Path

FILES = ("NOTICE", "README.md", "licences.json", "lock.json", "review.json", "sbom.cdx.json")
COMMIT = "d540f5934429bd548ba9c53da286028958e7506a"
FOLDER = "sdks/typescript/packages/proto"
TAG = "@ag-ui/proto@1.0.4"
PINNED_AT = "2026-11-21T04:06:43Z"
NPM_APPROVAL = "OWNER_ITEM_FETCH_BATCH 017a0db6"
PROTO_APPROVAL = "ORC-R05-AGUI-PROTO"
SCOPE = (
    "Scope R (owner 'Narrow scope (Recommended)', ORC-R05-SCOPE-R): mirrored are the adopted AG-UI server side (@ag-ui/proto "
    "and its dependency closure) and the two @copilotkit roots' own tarballs. The records-only closure of the @copilotkit "
    "roots (565 entries in the sizing run, report b67c80ff, including the deprecated hast 1.0.0 taken there under option A) is "
    "not mirrored: this is scope, not a gap. The repository that builds the reference UI pins that closure in its own dossier."
)
# The quarantine object, but for two values: minimumDays is read from the record alone, and used follows the entries. The text
# of decisionRef names the number of days, so its digest stands here.
QUARANTINE = {"source": "OWNER_DECISION", "policyItem": "SUPPLY-QUARANTINE-001", "exemption": {"kind": "SECURITY_UPDATE"}}
DECISION_REF_SHA256 = "86b049db5007136d4b5a110c56dceab14e8cacd7b38e2844d6be9ab3db46795f"
# path below FOLDER/src/proto: sha256, gitBlobSha1, size, generation
PROTO_PINS = {
    "events.proto": ("b311214f85c8c399d7ac90ba9e3cf64f78bc1c1557ab6c47f2536aa48540b9ab",
                     "f8e9c63f11dbb7160f452e6a4e290933fd226b18", 27844, "1795264044963225"),
    "patch.proto": ("a1aa17b357fe712b0a70569b03368cce00d8c8a1783a8aa97f7239aa9cb05fd1",
                    "bc2bff6fd97567975a32d2a54ed02dd9b1acda4e", 1580, "1795264045213252"),
    "types.proto": ("aa3d5017168336e152300d4328162b5cd41dbab9efba92593c13b79b4d50bc6a",
                    "46866cf9041f7ab528f4e9a01a5b7ae87361512c", 13078, "1795264045303629"),
}
PROTO_PATHS = [f"{FOLDER}/src/proto/{name}" for name in PROTO_PINS]
NPM_FIELDS = ("version", "filename", "sha256", "integrity", "size", "uploadTime", "licence", "generation", "role")
NPM_PINS = {
    "@ag-ui/core": ("1.0.4", "core-1.0.4.tgz", "2cd54a879083e0c351e8c38861b1d2e2b7355a5712b7128da690257c687dad19",
                    "sha512-Z/G3UXYRyZ/1LcOtCCf6RJiFPTjRqaNublW/kQ7wsfiP4Qw5oIVmvO6NkUQYoqCoMXuXggyD3MMH2Td5OVKECQ==",
                    193883, "2026-11-05T13:32:59.965Z", "MIT", "1795235495866577", "closure-of-reference"),
    "@ag-ui/proto": ("1.0.4", "proto-1.0.4.tgz", "f351b5f7ac651330d9e75c395f397540174f85a63fcfad33488dd949f3460501",
                     "sha512-+OAa2w1ELijSwNgNGvMDCIx5rFO+1NQDpwzoq1oXwE4L0qWciZnhIisocVzAKjtH7Ac/ONSyYR1t4qG3kMzRkw==",
                     154826, "2026-11-05T13:37:09.314Z", "MIT", "1795235496199951", "reference-package"),
    "@bufbuild/protobuf": ("2.17.0", "protobuf-2.17.0.tgz",
                           "3a630d8050f699f16588c1286cc7f22a1c8e2610969f5be69bd3cf97967d92ab",
                           "sha512-hcPkSz6D7MiTU/5VBBhK+kxaYDoOdQ6yJRFJ3kS8Nydp+VZXfg1vrpABKPNod8bXMufsVCmiUJVIKFzCzta4uw==",
                           254167, "2026-11-05T08:39:21.506Z", "(Apache-2.0 AND BSD-3-Clause)", "1795235496403741",
                           "closure-of-reference"),
    "@copilotkit/react-core": ("1.88.0", "react-core-1.88.0.tgz",
                               "d6cc2aca286b88dbe5ec282a4614146c9b6803ba4ca4121c858093f6d3139f4c",
                               "sha512-bo7iI+SM+zr4q5wD5UACii35CWhCYkKijpsEZJ1ohvAgcHVyuybLSgW8kmUMhSf8q2rD4JKFRVGv71oHKTI7hg==",
                               2668439, "2026-11-13T23:31:36.625Z", "MIT", "1795235497863682", "records-only"),
    "@copilotkit/react-ui": ("1.88.0", "react-ui-1.88.0.tgz",
                             "f8925cfad4ec9241001ea876b52cdae228293d5f9e2b8508015ab7ff1eca03c0",
                             "sha512-ucYnmIRji/1I+CLYE4qnk+DeSJC4x1O7+kJ9bAfpvPr1njzW6x5srNbz6IS946AnVDbxaip8aM7hNeXIOY1wJQ==",
                             422903, "2026-11-13T23:30:54.366Z", "MIT", "1795235498211837", "records-only"),
    "@protobuf-ts/protoc": ("2.11.1", "protoc-2.11.1.tgz",
                            "32e9679b37b45ab7fe59097d06fe39e094f72fba612449f622b3cf0826ba38d2",
                            "sha512-mUZJaV0daGO6HUX90o/atzQ6A7bbN2RSuHtdwo8SSF2Qoe3zHwa4IHyCN1evftTeHfLmdz+45qo47sL+5P8nyg==",
                            6092, "2025-06-18T19:58:15.363Z", "Apache-2.0", "1795235498363186", "closure-of-reference"),
}
FINDING = {"d": "fail-d", "tarballProto": [], "tarballOtherCount": 14, "tagTreeProto": PROTO_PATHS}
FORM = {"form": "protobuf", "provenance": "release-tag", "folder": FOLDER, "tagObjectType": "commit", "treeTruncated": False,
        "treesReplySha": COMMIT, "commitRead": "commit id known"}
_REACT = "^18 || ^19 || ^19.0.0-rc"
PEER_PINS = {  # (name, declared by): range
    ("zod", "@ag-ui/proto"): "^3.25.18 || ^4.0.0",
    ("react", "@copilotkit/react-core"): _REACT,
    ("react-dom", "@copilotkit/react-core"): _REACT,
    ("zod", "@copilotkit/react-core"): ">=3.25",
    ("react", "@copilotkit/react-ui"): _REACT,
}
MANIFEST_PINS = {
    "manifests/RUN-UI-ADOPT-001A/20261121T040643Z.json": {
        "sha256": "d4007ca25279998ff87e3911a4388430a74d28822ec77d96eefcffc1c73c5bd4", "generation": "1795235498454905",
        "job": "r05uiadoptfetch6", "mirrorCheck": {
            "name": "mck9", "resultSha256": "25ba6aca1320c889c4f024d2c1dbe1c929279165644a85da81e317cbaa615176"}},
    "manifests/RUN-UI-ADOPT-001A/proto-d540f593.json": {
        "sha256": "561e9dce0f1a6baa914369446c30968695577b6af1477b12b8a58d95b3c65e4e", "generation": "1795264045397571",
        "job": "r05uiadoptread1b", "mirrorCheck": {
            "name": "mck10", "resultSha256": "2fe99c3dcf0f2c72ea51baf696c3fd6393cc3e719a8e3573f0c9e167732c4128"}},
}
# Of the licence policy's default-allowed class, the terms that this record needs, each with what a copy has to carry.
DUTIES = {
    "Apache-2.0": "keep the licence text, the notices and any NOTICE file; mark changed files",
    "BSD-3-Clause": "keep the copyright line, the conditions and the disclaimer; no use of the names to endorse",
    "MIT": "keep the copyright line and the permission text",
}
NPM_BASIS = "npm registry version metadata, license field; no licence file read or hashed"
OPEN_REVIEWS = {  # review: why it is open
    "signatures-and-provenance":
        "No approved run read the signatures or provenance attestations of the 6 npm packages.",
    "known-vulnerabilities":
        "No approved run read a source of known vulnerabilities for the 6 npm packages or for the upstream of the "
        "3 .proto files.",
    "licence-and-notice-texts":
        "The licences are the declared ones. No licence or notice text was read, neither in the 6 mirrored "
        "tarballs nor at commit d540f593: the owner's answer allows exactly 3 file reads there.",
}
NOTICE_HEAD = """NOTICE for adoption/ag-ui (RUN-UI-ADOPT-PINS-001A)

This folder is a record. This repository holds none of the bytes of the parts below; our copies lie in the owner-held mirror.
Each line gives the licence that the part's npm registry metadata declares; the 3 .proto files take it from @ag-ui/proto 1.0.4.
No licence text, copyright line or NOTICE file of these parts was read. A packet that ships a copy, or code made from one,
reads them first and carries what they ask for.

"""

UPSTREAM_KEYS = ("source", "kind", "repository", "tag", "commit", "path", "sha256", "gitBlobSha1", "size", "mirrorKey",
                 "generation", "licence", "definitionsForm", "readApproval")
NPM_KEYS = ("ecosystem", "kind", "name", "version", "filename", "sha256", "integrity", "size", "uploadTime", "licence",
            "mirrorKey", "generation", "lifecycleScripts", "role", "fetchApproval")
PEER_KEYS = ("ecosystem", "kind", "name", "declaredRange", "peer", "declaredBy", "fetchApproval")
SHA256, SHA1 = r"[0-9a-f]{64}", r"[0-9a-f]{40}"
INTEGRITY, GENERATION = r"sha512-[A-Za-z0-9+/]{86}==", r"[1-9][0-9]{0,19}"
ADVISORY = re.compile(r"\b(CVE-[0-9]{4}-[0-9]{4,}|GHSA(-[0-9a-z]{4}){3})\b")
DOTTED = re.compile(r"[\w-]+(?:\.[\w-]+)+")
KNOWN_DOTTED = {*FILES, "adoption_check.py", "1.0.0", "1.0.4"}


class Refused(Exception):
    """The record breaks a rule; the text is that rule's closed code."""


def need(holds, code):
    if not holds:
        raise Refused(code)


def same(a, b):
    """Equal in value and in JSON type: True is not 1, and 7.0 is not 7."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def keys(value, wanted, code, optional=()):
    need(type(value) is dict and set(wanted) <= set(value) <= {*wanted, *optional}, code)


def whole(pattern, value, code):
    """From the first character to the last: "$" would let a line end pass."""
    need(type(value) is str and re.fullmatch(pattern, value, re.ASCII) is not None, code)


def parse(data):
    """JSON in UTF-8, each member once, no NaN."""
    def once(pairs):
        need(len({name for name, _ in pairs}) == len(pairs), "JSON_MEMBER_TWICE")
        return dict(pairs)

    def never(_):
        raise Refused("JSON_FORM")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=once, parse_constant=never)
    except (ValueError, RecursionError):
        raise Refused("JSON_FORM") from None


def load(folder):
    """The six files. What cannot be read is refused as a missing file is, and its path is not told."""
    try:
        return _load(Path(folder))
    except OSError:
        raise Refused("FILES") from None


def _load(folder):
    need(folder.is_dir(), "FOLDER")
    found = list(folder.iterdir())
    need(sorted(p.name for p in found) == sorted(FILES), "FILES")
    need(all(p.is_file() and not p.is_symlink() for p in found), "FILES")
    out = {}
    for name in FILES:
        data = (folder / name).read_bytes()
        try:
            out[name] = parse(data) if name.endswith(".json") else data.decode("utf-8")
        except UnicodeDecodeError:
            raise Refused("TEXT_FORM") from None
    return out


def moment(text, code):
    whole(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{3})?Z", text, code)
    try:
        return datetime.datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError:
        raise Refused(code) from None


def quarantine(value):
    """The number is read from here alone; this file holds none to compare it with."""
    keys(value, ("minimumDays", "decisionRef", *QUARANTINE), "QUARANTINE_KEYS")
    need(type(value["minimumDays"]) is int, "MINIMUM_DAYS_TYPE")
    need(value["minimumDays"] > 0, "MINIMUM_DAYS")
    need(type(value["decisionRef"]) is str, "QUARANTINE_DECISION")
    decision = hashlib.sha256(value["decisionRef"].encode("utf-8", "replace")).hexdigest()
    need(decision == DECISION_REF_SHA256, "QUARANTINE_DECISION")
    keys(value["exemption"], ("kind", "used"), "QUARANTINE_EXEMPTION")
    need(type(value["exemption"]["used"]) is bool, "QUARANTINE_EXEMPTION")
    fixed = {**{name: value[name] for name in QUARANTINE}, "exemption": {"kind": value["exemption"]["kind"]}}
    need(same(fixed, QUARANTINE), "QUARANTINE_OBJECT")


def exempt(entry):
    if "exemption" not in entry:
        return False
    value = entry["exemption"]
    keys(value, ("kind", "used", "reason"), "EXEMPTION")
    need(value["kind"] == "SECURITY_UPDATE" and value["used"] is True and type(value["reason"]) is str, "EXEMPTION")
    need(ADVISORY.search(value["reason"]) is not None, "EXEMPTION_REASON")
    return True


def bytes_of(entry):
    """What each entry with bytes has: digest, size, generation and the mirror's key."""
    whole(SHA256, entry["sha256"], "SHA256_FORM")
    need(type(entry["size"]) is int, "SIZE_TYPE")
    whole(GENERATION, entry["generation"], "GENERATION_FORM")
    need(same(entry["mirrorKey"], "sha256/" + entry["sha256"]), "MIRROR_KEY")


def npm(entry):
    keys(entry, NPM_KEYS, "NPM_KEYS", ("exemption", "definitionsFinding"))
    bytes_of(entry)
    whole(INTEGRITY, entry["integrity"], "INTEGRITY_FORM")
    need(type(entry["name"]) is str and entry["name"] in NPM_PINS, "NPM_NAME")
    for field, pin in zip(NPM_FIELDS, NPM_PINS[entry["name"]]):
        need(same(entry[field], pin), "NPM_PIN_" + field)
    need(entry["ecosystem"] == "npm" and same(entry["lifecycleScripts"], []), "NPM_PIN_fixed")
    need(entry["fetchApproval"] == NPM_APPROVAL, "FETCH_APPROVAL")
    need(("definitionsFinding" in entry) == (entry["name"] == "@ag-ui/proto"), "FINDING")
    if "definitionsFinding" in entry:
        keys(entry["definitionsFinding"], FINDING, "FINDING")
        need(type(entry["definitionsFinding"]["tarballOtherCount"]) is int, "COUNT_TYPE")
        need(same(entry["definitionsFinding"], FINDING), "FINDING")


def upstream(entry, by_tag):
    keys(entry, UPSTREAM_KEYS, "UPSTREAM_KEYS", ("exemption",))
    bytes_of(entry)
    whole(SHA1, entry["gitBlobSha1"], "BLOB_FORM")
    need(type(entry["tag"]) is str and entry["tag"] in by_tag, "TAG_WITHOUT_NPM_ENTRY")
    need(entry["path"] in PROTO_PATHS, "UPSTREAM_PATH")
    pin = PROTO_PINS[entry["path"].rsplit("/", 1)[1]]
    for field, value in zip(("sha256", "gitBlobSha1", "size", "generation"), pin):
        need(same(entry[field], value), "UPSTREAM_PIN_" + field)
    fixed = {"source": "git", "repository": "ag-ui-protocol/ag-ui", "tag": TAG, "commit": COMMIT, "definitionsForm": FORM}
    need(all(same(entry[field], value) for field, value in fixed.items()), "UPSTREAM_PIN_fixed")
    need(entry["readApproval"] == PROTO_APPROVAL, "READ_APPROVAL")
    need(entry["licence"] == by_tag[entry["tag"]]["licence"], "UPSTREAM_LICENCE")


def peer(entry):
    keys(entry, PEER_KEYS, "PEER_KEYS")
    keys(entry["declaredBy"], ("name", "version"), "PEER_KEYS")
    need(type(entry["name"]) is str and type(entry["declaredBy"]["name"]) is str, "PEER_PIN")
    pair = (entry["name"], entry["declaredBy"]["name"])
    need(pair in PEER_PINS and entry["declaredRange"] == PEER_PINS[pair], "PEER_PIN")
    need(entry["declaredBy"]["version"] == NPM_PINS[pair[1]][0] and entry["ecosystem"] == "npm", "PEER_PIN")
    need(entry["peer"] is True and entry["fetchApproval"] == NPM_APPROVAL, "PEER_PIN")


def named(entry):
    """The entry's name in the other files."""
    if entry["kind"] == "upstream-definitions":
        return f"{entry['path']}@{entry['commit']}"
    if entry["kind"] == "peer":
        return f"peer {entry['name']} of {entry['declaredBy']['name']}@{entry['declaredBy']['version']}"
    return f"{entry['name']}@{entry['version']}"


def old_enough(upload_time, days, pinned_at):
    """An entry that is exactly so many days old is old enough."""
    try:
        return moment(upload_time, "UPLOAD_TIME") + datetime.timedelta(days=days) <= moment(pinned_at, "PINNED_AT")
    except OverflowError:
        return False


def lock(value):
    keys(value, ("quarantine", "pinnedAt", "scopeStatement", "manifests", "entries"), "LOCK_KEYS")
    quarantine(value["quarantine"])
    need(value["pinnedAt"] == PINNED_AT, "PINNED_AT")
    need(value["scopeStatement"] == SCOPE, "SCOPE")
    need(type(value["manifests"]) is list and type(value["entries"]) is list, "LOCK_KEYS")
    for row in value["manifests"]:
        keys(row, ("object", "sha256", "generation", "job", "mirrorCheck"), "MANIFEST_KEYS")
        keys(row["mirrorCheck"], ("name", "resultSha256"), "MANIFEST_KEYS")
        whole(SHA256, row["sha256"], "SHA256_FORM")
        whole(SHA256, row["mirrorCheck"]["resultSha256"], "SHA256_FORM")
        whole(GENERATION, row["generation"], "GENERATION_FORM")
        need(type(row["object"]) is str and row["object"] in MANIFEST_PINS, "MANIFEST_PIN")
        need(same({k: v for k, v in row.items() if k != "object"}, MANIFEST_PINS[row["object"]]), "MANIFEST_PIN")
    need(sorted(row["object"] for row in value["manifests"]) == sorted(MANIFEST_PINS), "MANIFEST_COUNT")

    kinds = {"npm-artifact": [], "upstream-definitions": [], "peer": []}
    for entry in value["entries"]:
        need(type(entry) is dict and type(entry.get("kind")) is str and entry["kind"] in kinds, "KIND")
        kinds[entry["kind"]].append(entry)
    for entry in kinds["npm-artifact"]:
        npm(entry)
    by_tag = {named(entry): entry for entry in kinds["npm-artifact"]}
    for entry in kinds["upstream-definitions"]:
        upstream(entry, by_tag)
    for entry in kinds["peer"]:
        peer(entry)
    need(sorted(e["name"] for e in kinds["npm-artifact"]) == sorted(NPM_PINS), "ENTRY_COUNT")
    need(sorted(e["path"] for e in kinds["upstream-definitions"]) == sorted(PROTO_PATHS), "ENTRY_COUNT")
    need(sorted((e["name"], e["declaredBy"]["name"]) for e in kinds["peer"]) == sorted(PEER_PINS), "ENTRY_COUNT")

    used = [exempt(entry) for entry in value["entries"] if entry["kind"] != "peer"]
    need(value["quarantine"]["exemption"]["used"] == any(used), "EXEMPTION_USED")
    for entry in kinds["npm-artifact"] + kinds["upstream-definitions"]:
        uploaded = by_tag.get(entry.get("tag"), entry)["uploadTime"]
        need(old_enough(uploaded, value["quarantine"]["minimumDays"], value["pinnedAt"]) or exempt(entry), "RELEASE_AGE")


def with_bytes(record):
    return [entry for entry in record["entries"] if entry["kind"] != "peer"]


def terms_of(licence):
    terms = licence.strip("()").split(" AND ")
    need(all(term in DUTIES for term in terms), "LICENCE_CLASS")
    return terms


def basis_of(entry, record):
    """Where an entry's licence comes from. No licence text was read for any of them."""
    if entry["kind"] == "npm-artifact":
        return NPM_BASIS
    first = next(other for other in record["entries"] if named(other) == entry["tag"])
    return f"derived from npm entry {first['name']} {first['version']} (sha256 {first['sha256']})"


def licences_from(record):
    """licences.json as the lock wants it."""
    return {
        "class": "DEFAULT_ALLOWED",
        "exceptions": [],
        "entries": [{"entry": named(e), "licence": e["licence"], "terms": terms_of(e["licence"]),
                     "basis": basis_of(e, record)} for e in with_bytes(record)],
        "duties": {term: DUTIES[term] for term in sorted({t for e in with_bytes(record) for t in terms_of(e["licence"])})},
        "peers": "no licence is recorded for a peer: it has no version and no bytes here",
    }


def sbom_from(record):
    """sbom.cdx.json as the lock wants it: one component for each entry, none more."""
    components = []
    for entry in record["entries"]:
        if entry["kind"] == "peer":
            components.append({"type": "library", "bom-ref": named(entry), "name": entry["name"], "scope": "excluded",
                               "properties": [{"name": "planeon:declaredRange", "value": entry["declaredRange"]}]})
            continue
        component = {"type": "library", "bom-ref": named(entry), "name": entry.get("name", entry.get("path")),
                     "version": entry.get("version", entry.get("commit")),
                     "hashes": [{"alg": "SHA-256", "content": entry["sha256"]}],
                     "licenses": [{"expression": entry["licence"]}],
                     "properties": [{"name": "planeon:size", "value": str(entry["size"])},
                                    {"name": "planeon:mirrorKey", "value": entry["mirrorKey"]},
                                    {"name": "planeon:licenceBasis", "value": basis_of(entry, record)}]}
        if entry["kind"] == "npm-artifact":
            raw = base64.b64decode(entry["integrity"].split("-", 1)[1])
            component["hashes"].append({"alg": "SHA-512", "content": raw.hex()})
            component["purl"] = "pkg:npm/" + entry["name"].replace("@", "%40") + "@" + entry["version"]
        else:
            component["type"] = "file"
            component["properties"].append({"name": "planeon:gitBlobSha1", "value": entry["gitBlobSha1"]})
        components.append(component)
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components}


def ages_from(record):
    """The release-age rows of review.json. They hold no number of days: that stands in the quarantine object alone."""
    by_tag = {named(entry): entry for entry in record["entries"] if entry["kind"] == "npm-artifact"}
    return [{"entry": named(e), "uploadTime": by_tag.get(e.get("tag"), e)["uploadTime"],
             "state": "EXEMPT_SECURITY_UPDATE" if "exemption" in e else "OLD_ENOUGH"} for e in with_bytes(record)]


def notice_from(record):
    """NOTICE as the lock wants it, word for word."""
    return NOTICE_HEAD + "".join(f"- {named(entry)}: {entry['licence']}\n" for entry in with_bytes(record))


def review(value, record):
    keys(value, ("gates", "evidenceState", "pinnedAt", "releaseAge", "licenceFileAtCommit", "open"), "REVIEW_KEYS")
    need(same(value["gates"], {"G1": "CLAIMED", "G2": "PART_OPEN"}), "REVIEW_GATES")
    need(value["evidenceState"] == "PACKET_PUBLISHED", "REVIEW_STATE")
    need(value["pinnedAt"] == record["pinnedAt"] and same(value["releaseAge"], ages_from(record)), "REVIEW_AGE")
    need(value["licenceFileAtCommit"] == "NOT_READ", "REVIEW_LICENCE_FILE")
    still_open = [{"review": name, "state": "OPEN", "reason": reason} for name, reason in OPEN_REVIEWS.items()]
    need(same(value["open"], still_open), "OPEN_REVIEWS")


def hosted(text):
    """An address, or a dotted name or number that this record has no reason to hold."""
    return "://" in text or not KNOWN_DOTTED.issuperset(DOTTED.findall(text))


def check(files):
    """Raise Refused at the first broken rule; return the closed counts of a good record."""
    record = files["lock.json"]
    lock(record)
    need(same(files["licences.json"], licences_from(record)), "LICENCES")
    need(same(files["sbom.cdx.json"], sbom_from(record)), "SBOM")
    review(files["review.json"], record)
    need(files["NOTICE"] == notice_from(record), "NOTICE")
    need(SCOPE in files["README.md"], "README_SCOPE")
    reasons = [entry["exemption"]["reason"] for entry in record["entries"] if "exemption" in entry]
    need(not any(hosted(text) for text in (files["README.md"], *reasons)), "HOSTED_NAME")
    kinds = [entry["kind"] for entry in record["entries"]]
    return {"component": "ag-ui", "upstreamDefinitions": kinds.count("upstream-definitions"),
            "npmArtifacts": kinds.count("npm-artifact"), "peers": kinds.count("peer"), "manifests": len(record["manifests"]),
            "mirroredBytes": sum(entry["size"] for entry in with_bytes(record)), "openReviews": len(OPEN_REVIEWS)}


def main(arguments):
    if len(arguments) != 1:
        print(json.dumps({"result": "USAGE"}))
        return 2
    try:
        counts = check(load(arguments[0]))
    except Refused as refusal:
        print(json.dumps({"result": "REFUSED", "rule": str(refusal)}))
        return 1
    print(json.dumps({"result": "RECORD_HOLDS", **counts}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
