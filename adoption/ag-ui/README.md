# ag-ui: the adoption record

Pins of AG-UI's own event definitions for the experience gateway (packet RUN-UI-ADOPT-PINS-001A). Nothing here is installed,
generated from or shipped, and the repository holds none of the bytes.

| File | What it holds |
|---|---|
| `lock.json` | the pins: 3 `.proto` files (the server-side reference), 6 npm tarballs (records), 5 npm peers (names and ranges alone) |
| `sbom.cdx.json` | the same 14 entries as a CycloneDX SBOM |
| `licences.json`, `NOTICE` | the declared licences and what a copy has to carry |
| `review.json` | the release ages, and what of gate G2 is still open |

**Reference.** The 3 files at commit `d540f593`, which the upstream's release tag `@ag-ui/proto@1.0.4` names. The npm tarball of
the same version holds no `.proto`, so it is a record only.

**Scope.** Scope R (owner 'Narrow scope (Recommended)', ORC-R05-SCOPE-R): mirrored are the adopted AG-UI server side (@ag-ui/proto and its dependency closure) and the two @copilotkit roots' own tarballs. The records-only closure of the @copilotkit roots (565 entries in the sizing run, report b67c80ff, including the deprecated hast 1.0.0 taken there under option A) is not mirrored: this is scope, not a gap. The repository that builds the reference UI pins that closure in its own dossier.

**Mirror.** The 9 objects (3742812 bytes) lie in an owner-held, write-once store, each under its sha256. Two later checks read
them back and found no difference: `mck9` the npm objects, `mck10` the `.proto` files.

**Release age.** `review.json` gives an upload time for each file. A `.proto` file has none of its own: the time in its row is that
of the npm entry `@ag-ui/proto` 1.0.4, which its release tag names.

**Open, never passed:** signatures and provenance, known vulnerabilities, and the licence and notice texts. A later packet
closes them before it installs, generates from or ships one of these parts.

**Check:** `python3 -I -B scripts/adoption_check.py adoption/ag-ui`. It works offline and refuses the record at the first broken rule.
