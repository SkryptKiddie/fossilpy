# Basic Usage Guide

This guide walks through inspecting a Plan 9 Fossil image with fossil.py.
It uses Python 3.9 or newer, and the Python standard library.
Run the commands from the project directory.

## 1. Choose An Image

Work from a verified copy. The tool opens its input read-only, but it expects a
**raw disk or partition image** (tested dd & VMDK).

The examples use the resolved full-disk image `Plan9-flat.vmdk`.
For a different image, replace the filename and find its offset:

```powershell
py -3 fossil.py Plan9-flat.vmdk scan
```

`scan` may take time because it reads the whole image. It reports candidate
filesystem start offsets in bytes. Use the reported **offset**, not the header
location, in later commands. The resolved image's offset is `104890368`:

```powershell
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 info
```

Offsets depend on the input. The earlier partition-only acquisition used
`104858112`; do not reuse that offset for the resolved whole-disk image.
`--offset` goes before the command and defaults to zero when omitted.

## 2. Browse And Inspect

Fossil normally exposes `/active`, `/snapshot`, and `/archive`. Start with
`/active` for the current filesystem:

```powershell
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 ls /active
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 ls /active/adm --json
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 stat /active/adm/users
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 cat /active/adm/users
```

`ls` displays a long listing. Directories end in `/` and are blue on supported
interactive terminals; executable files are green. Set `NO_COLOR` to disable
color. `--json` emits
JSON Lines without colors or added markers. `stat` includes the
stored `qid`, Plan 9's closest equivalent to an inode number. The tool reports
raw QIDs without normalizing QID spaces, so the same number can appear in more
than one snapshot or filesystem. `cat` writes raw file bytes; binary files can
contain terminal control characters.

To save a tree or a Sleuth Kit mactime bodyfile:

```powershell
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 tree /active --output tree.txt
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 bodyfile /active --output filesystem.body
mactime -b filesystem.body -y
```

`mactime` is a separate Sleuth Kit tool. The bodyfile uses placeholders for
unknown numeric ownership and creation time; see the README before interpreting
its timeline.

## 3. Extract And Trace

Extract one file, calculate its hash, or inspect where its blocks are stored:

```powershell
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 extract /active/adm/users users.recovered
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 hash /active/adm/users
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 provenance /active/adm/users
```

`extract` creates a new host file without overwriting an existing one. The
provenance report is JSON Lines: block chains may identify local Fossil blocks,
Venti clumps, or sparse ranges. Venti payloads are checked against their stored
scores, but that does not prove authenticity or historical completeness.

To locate and recover a reachable file by its stored QID:

```powershell
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 find-qid 6 --scope /active/adm/users
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 recover-qid 6 users-by-qid.recovered --path /active/adm/users
```

Without `--path`, recovery searches the selected scope and refuses ambiguous
matches. A successful recovery prints a JSON report containing its size and
SHA-256.

## 4. Check Snapshots And Data

```powershell
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 snapshots /snapshot
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 verify /active/386/bin/ip/httpd --output verify.jsonl
```

`verify` checks reachable streams and reports entries and a final summary. It
is **not** a complete filesystem checker or repair tool. A zero exit status can
still include warnings. Snapshot availability depends on retained blocks and
accessible Venti data.

## 5. Investigate Deleted Data

```powershell
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 deleted --text 'example'
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 carve-qid 6 --output candidates.jsonl
```

`deleted` reports matching free or closed **blocks**, not confirmed deleted
files. `carve-qid` searches local Fossil blocks for QID-bearing metadata
remnants. Candidates can be stale, false positives, or still associated with
snapshots; a matching QID is not proof of file identity. Reconstructing a
carved candidate requires an explicitly selected possible parent, and the
result remains unverified. See the README's QID recovery section for details.

## Check Results

- Commands writing output files use exclusive creation; choose a new filename.
- After a command, inspect PowerShell's `$LASTEXITCODE`: nonzero means an error.
  A failed or interrupted command can leave an incomplete output file.
- Keep stderr with your results. A Venti arena-tail warning means a verified
  block was found beyond the trailer's recorded end; it is not proof of when the
  block was committed.
- The tool only reads Venti arenas present in the same image. Missing or corrupt
  blocks can prevent a complete result.

For every command and its options, run `py -3 fossil.py IMAGE COMMAND --help`.
For format details and limitations, see [README.md](README.md).