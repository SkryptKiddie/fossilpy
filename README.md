## Getting Started

For a step-by-step introduction, see the [Basic Usage Guide](USAGE.md).
For artifact locations and observations from the test image, see
[Plan 9 Forensic Artifacts](FORENSIC-ARTIFACTS.md).

fossil.py requires Python 3.9 or newer and uses only the standard library.
It accepts a **raw disk or partition image**, including the raw flat extent of a
VMDK. 

The input image is opened read-only. A failed traversal or extraction can leave partial output: check the exit status and retain stderr, including any Venti arena-tail warning, before relying on a result.

The examples below use `Plan9-flat.vmdk`, the resolved full-disk image
used for development. Run them in PowerShell from the project directory:

```powershell
py -3 fossil.py Plan9-flat.vmdk scan
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 info
py -3 fossil.py Plan9-flat.vmdk --offset 104890368 tree /active --output tree.txt
```

`scan` searches the entire image for plausible Fossil headers. Use the reported
**filesystem start offset in bytes**, not the header's location, for subsequent
commands; confirm the candidate with `info`. The resolved full disk uses
`104890368`. The earlier partition-only acquisition used `104858112`: its image
begins 63 sectors into the original disk. Offsets are relative to the selected
image, so they differ between these two acquisitions.

## Command Reference

General syntax, with `--offset` before the command:

```text
py -3 fossil.py IMAGE [--offset BYTE_OFFSET] COMMAND [ARGUMENTS]
py -3 fossil.py IMAGE COMMAND --help
```

`--offset` defaults to zero and accepts decimal or `0x`-prefixed hexadecimal.
Paths below are Fossil paths, not host paths; most optional paths default to `/`.

| Command | Usage | Result |
| --- | --- | --- |
| `scan` | `scan` | Locate candidate Fossil headers. |
| `info` | `info` | Show filesystem layout, active root and epoch range. |
| `ls` | `ls [PATH] [-l \| --json]` | List a directory or file in long format, or as JSON Lines. |
| `walk` | `walk [PATH]` | Recursively list entries, including the starting path, as JSON Lines. |
| `tree` | `tree [PATH] [--output FILE]` | Render a readable tree. |
| `stat` | `stat PATH [--json]` | Show one entry's metadata, or the complete metadata and source stream as JSON. |
| `hash` | `hash PATH` | Calculate a file's SHA-256 digest. |
| `cat` | `cat PATH` | Stream one file's contents to standard output. |
| `extract` | `extract PATH OUTPUT` | Extract one file to a new host file. |
| `find-qid` | `find-qid QID [--scope PATH] [--output FILE]` | Find reachable entries by stored QID. |
| `carve-qid` | `carve-qid QID [--state STATE] [--output FILE]` | Scan local blocks for unverified QID metadata remnants. |
| `recover-qid` | `recover-qid QID OUTPUT [--scope PATH \| --path PATH \| --candidate BLOCK OFFSET --parent PATH]` | Recover a reachable file or an explicitly selected carved candidate. |
| `bodyfile` | `bodyfile [PATH] [--output FILE]` | Produce a Sleuth Kit mactime bodyfile. |
| `provenance` | `provenance [PATH] [--recursive] [--output FILE]` | Trace logical blocks to local, Venti, or sparse storage. |
| `verify` | `verify [PATH] [--output FILE]` | Check reachable file and directory streams. |
| `snapshots` | `snapshots [PATH]` | Find snapshot-marked directories. |
| `compare` | `compare BEFORE AFTER` | Compare files or directory trees. |
| `labels` | `labels [--state all\|free\|allocated\|closed\|bad]` | Enumerate data-block labels. |
| `label` | `label ADDRESS` | Inspect one data-block label. |
| `block` | `block ADDRESS OUTPUT` | Export a complete raw data block. |
| `deleted` | `deleted [--text TEXT \| --hex HEX]` | Scan free and closed blocks for candidate remnants. |

For example:

```powershell
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 ls /active
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 ls /active --json
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 cat /active/adm/users
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 stat /active/adm/users
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 hash /active/adm/users
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 extract /active/adm/users users.recovered
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 find-qid 6 --scope /active/adm/users
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 recover-qid 6 users-by-qid.recovered --path /active/adm/users
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 provenance /active/adm --recursive --output provenance.jsonl
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 verify /active/386/bin/ip/httpd --output verify.jsonl
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 bodyfile /active --output filesystem.body
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 labels --state allocated
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 label 10
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 block 10 block10.raw
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 deleted --text 'example'
```

`scan` searches the entire image and reports structurally plausible headers;
confirm each candidate with `info`. The offset defaults to zero. `walk` and
`ls --json` emit one JSON record per line; `walk` includes its starting path. `stat --json`, `info`,
and `label` emit JSON objects. `labels` can filter `all`, `free`, `allocated`,
`closed`, or `bad`; allocated includes closed blocks. Label and block addresses
are relative to the Fossil data area, while reported offsets are absolute byte
offsets within the supplied image. `block` exports the entire raw block regardless
of its allocation state; it does not assert that the block belongs to a file.

## Listing And Reading Files

`ls [PATH]` lists directory entries in a long format resembling `ls -l`: mode,
owner, group, stream size, modification time in UTC, and name. The explicit
`-l` option selects the same default format. Entries are sorted by their stored
UTF-8 name bytes. Names or owner/group values containing whitespace, control
characters, or non-ASCII characters are JSON-quoted and escaped for display.
For a file path, `ls` displays that file. Directory sizes are the lengths of
their directory streams, not child counts. The displayed mode uses Unix-style
type and permission bits; use `stat` to inspect the full stored Plan 9 mode.

`stat PATH` displays a summary using Fossil's raw QID, named owner
and group, stream data-block size, and UTC timestamps at one-second resolution.
It omits fields not supplied by Fossil, including allocated block count, device
number, link count, numeric owner/group IDs, and birth time. Change time is the
entry change time, not creation time. `stat PATH --json` retains the full metadata
and stream object for scripts, including entry indices and generations.

Directory names end in `/`. On supported interactive terminals, directories are
blue and executable files are green. Redirected output stays uncolored, as does
output with a nonempty `NO_COLOR` environment variable or `TERM=dumb`. JSON
output has neither color nor added `/` markers.

For scripts that used the earlier JSON output, use `ls [PATH] --json`. Directory
entries are emitted in their stored enumeration order in this mode.

`cat PATH` writes one file's bytes to standard output without adding a newline;
it also reads Venti-backed files. It rejects directories and reports warnings or
errors on stderr. On error, stdout can already contain a partial file: check the
exit status. Binary files can contain terminal control sequences, and shell
pipelines or redirection can transform bytes; use `extract PATH OUTPUT` to
write a byte-preserving new host file instead.

## QID Lookup And Recovery

QIDs are stored file identifiers, not physical block addresses. `stat PATH --json`
reports the raw `qid`, entry index and generation. These QIDs are not normalized
through QID-space mappings and can repeat across snapshots or filesystems;
record the image, filesystem offset, path and snapshot context as well.
QIDs accept decimal or `0x`-prefixed hexadecimal values.

`find-qid QID [--scope PATH]` walks the reachable tree and emits matching entries
as JSON Lines. Its default scope is `/`, including reachable snapshots and
archives. `--output FILE` creates a new report without overwriting an existing
file. An empty successful report means no match in the searched reachable tree,
not proof that no deleted or inaccessible version exists. A traversal error
returns nonzero and can leave partial output.

`recover-qid QID OUTPUT` searches the reachable tree, then recovers the file
only if exactly one entry matches. If multiple versions match, select one with
`--path PATH`, or restrict the search with `--scope PATH`. `--path` verifies the
stored QID before opening the new output file. Successful recovery prints a JSON
report with the selected path, size and SHA-256. Directories cannot be recovered
as files. A read failure can leave a partial output; check the exit status.

`carve-qid QID` scans raw local Fossil data blocks for metadata prefixes bearing
the QID, even if the active root is damaged. By default it scans free and closed
blocks; `--state free`, `closed`, `allocated`, or `all` changes the selection.
`allocated` includes closed allocated blocks; `all` also includes bad and
otherwise unusual label states. The scan does **not** examine Venti arena
contents, separate Venti stores, or bytes outside the Fossil data area.

Each JSON candidate records the block label, block-relative and image-relative
offsets, mandatory metadata prefix, and SHA-256 of the entire containing block.
`indexed_in_block` is true or false only when the containing metadata block's
index could be parsed; otherwise it is null. Optional metadata is not parsed.
Candidates may be stale, false positives, active data, or part of retained
snapshots; a closed block is not proof of deletion. Metadata may also have been
zeroed or overwritten, so absence of a match is not proof of absence.

To attempt reconstruction from a version-9 carved metadata candidate, an
examiner must select its data-block address and block-relative offset and name a
possible reachable parent directory:

```powershell
py -3 fossil.py IMAGE --offset BYTE_OFFSET carve-qid 999 --output candidates.jsonl
py -3 fossil.py IMAGE --offset BYTE_OFFSET recover-qid 999 candidate.bin --candidate BLOCK OFFSET --parent /active/example
```

Replace `BLOCK` and `OFFSET` with `label.address` and `block_offset` from a
candidate. The tool checks the record's QID, the selected parent's stream slot
and generation, rejects conflicts with reachable entries, and reads blocks using
the normal label and Venti checks. It **cannot prove that the selected parent
belongs to the carved record**: the output is marked `unverified_candidate`
and a warning is emitted. A removed or overwritten stream entry cannot be
reconstructed this way. Version-7/8 records can be reported by the scanner but
are not supported for carved reconstruction. Preserve the candidate report,
output hash and warning, and independently validate any recovered content.

## How Fossil Works

Fossil is a Plan 9 file server, normally accessed through the 9P protocol. Its
active filesystem is stored on a Fossil disk partition; Venti can hold archival
blocks. The server conventionally exposes three top-level trees: `/active` for
the current filesystem, `/snapshot` for temporary snapshots, and `/archive`
for archival snapshots. A Plan 9 namespace can mount a subtree such as
`/active` as `/`, so a running system's root is not necessarily the root of the
underlying Fossil filesystem. See the [Fossil manual](https://9p.io/magic/man2html/4/fossil)
and the bundled [name spaces paper](Documents/The%20Use%20of%20Name%20Spaces%20in%20Plan%209.pdf).

### Disk Layout

A whole disk can contain a Plan 9 partition with a text subpartition table in
its second sector. The test image's table names `9fat`, `nvram`, `fossil`,
`arenas`, `isect`, and `swap`. The `fossil` subpartition and Venti `arenas` are
distinct regions: imaging only Fossil can omit blocks that it references in
Venti. Partition arrangements vary; a partition-only image need not include an
MBR or the Venti regions.

The supported Fossil header starts **128 KiB from the beginning of the Fossil
partition**, not from the beginning of every disk image. Its version, block size,
and superblock, label, data and end locations are stored in big-endian order.
Those locations are measured in filesystem blocks relative to the Fossil
partition. The test filesystem uses 8192-byte blocks, superblock 18, labels
starting at block 19, data starting at block 291, and end block 159298. These
values are read from the header and are not universal constants.

The superblock records the active root block, the retained low and current high
epochs, the next QID, and archival bookkeeping. Data-block addresses used by
`label`, `block` and `provenance` are **relative to the data area**. For image
offset `O`, block size `B`, data-area start `D`, and data-block address `A`:

```text
absolute data-block byte offset = O + (D + A) * B
```

Each local data block also has a 14-byte label containing its state, type,
creation epoch, close epoch and tag. Labels are packed into the label area with
`floor(B / 14)` labels per filesystem block. State flags distinguish allocated,
copied, Venti-backed and closed blocks; closed does not necessarily mean
recoverable or deleted, because retained snapshots can still reference them.
The reader checks local block labels against expected types and tags. These
structures and constants are defined by
[Fossil's dat.h](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/dat.h),
[pack.c](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/pack.c),
and [disk.c](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/disk.c).

### Files And Directories

Fossil represents file contents and directory structures as **streams**. A
40-byte stream entry records a generation number, pointer-block and data-block
sizes, flags, tree depth, stream size, and a 20-byte score or local-block
reference. A depth-zero stream refers directly to a data or directory block;
larger streams use one or more levels of pointer blocks containing 20-byte
scores. An empty-block score represents zero-filled data or absent pointers.

Directories use parallel streams: one contains stream entries for their
children, while another contains indexed, variable-length metadata records.
Those records provide names, entry indices and generations, QIDs, owner and
group names, times and mode flags. Generations help detect references to reused
entries. QIDs and optional QID-space information are reported as stored; this
tool does not normalize them into globally unique inode numbers. See
[Fossil's source.c](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/source.c),
[vac.c](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/vac.c),
and [vac.h](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/vac.h).

### Snapshots And Venti

Snapshots use copy-on-write and epochs: older blocks can be shared until a
change requires a new block. Temporary snapshots can expire as storage is
reclaimed; archived snapshots can depend on Venti. A label's creation and close
epochs help describe a block's lifetime, but a matching label alone does not
prove that a historical tree is complete or internally consistent.

Venti identifies stored blocks by a 20-byte SHA-1 **score**. Blocks are stored
in arena records called clumps, sometimes compressed; an index normally locates
them by score. Venti can omit trailing zero data or empty scores from stored
blocks, so clients extend them after retrieval. The local reader reconstructs
those blocks and checks each decoded payload against its score before use. A
matching score checks the retrieved bytes against the reference; it does not
establish acquisition integrity, provenance, or historical completeness. See
the [Venti concepts and protocol manual](https://9p.io/magic/man2html/6/venti),
the [Venti server manual](https://9p.io/magic/man2html/8/venti), and
[Fossil's cache implementation](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/cache.c).

The bundled [The Plan 9 File Server](Documents/The%20Plan%209%20File%20Server.pdf)
paper describes the earlier Emelie/kfs file server, not Fossil's disk format.
It is useful historical context; the Fossil and Venti references above are the
sources for the structures described here.

## Venti Blocks

When a full disk or Plan 9 partition image includes its `arenas` partition,
the tool locates it from the Plan 9 partition table and reads Venti blocks
directly. It supports uncompressed and whack-compressed clumps, validates the
stored score, and builds an in-memory lookup from arena records on first use.
Indexing and decompression can take time on large images. A Venti server or a
separate arena image is not currently supported; missing blocks remain errors.

The resolved test disk contains valid clumps beyond an arena trailer's recorded
end. The reader scans that log tail without changing the image, checks a block's
score before use, and warns on stderr when it uses one. A matching score does
not establish when the block was committed or prove overall filesystem
consistency. Capture and preserve warnings with forensic results.

## Block Provenance

`provenance [PATH]` emits JSON Lines tracing the requested file or directory's
stream blocks. `--recursive` includes descendants; `--output FILE` creates a
new ASCII JSON Lines file and refuses to overwrite an existing one. The default
path is `/`, and a directory reports both its directory-entry stream and its
directory-metadata stream. Empty streams get an `empty` record.

Each readable block record contains its path, raw QID, stream generation and
snapshot context, stream kind, logical block number, byte offset and length.
`chain` lists the indirect pointer blocks followed by the data block; a pointer
block includes the selected `pointer_index`. Each chain element is one of:

- `local`: Fossil data-block address and label, including absolute image offsets,
	expected type and tag, allocation state, and epochs.
- `venti`: score, arena name, block types, absolute clump-header and payload
	offsets, stored and decoded sizes, compression, score-verification result,
	and whether the record lies beyond the arena trailer's recorded end.
- `sparse`: a zero-filled range represented by Fossil's empty-block score.

Venti clump offsets refer to stored records, not directly to decompressed file
bytes. Venti blocks may be zero-extended after decoding; indirect pointer blocks
use empty scores for absent trailing pointers. `arena_tail` identifies a clump
past the trailer boundary, not a confirmed commit state. QIDs may be reused or
offset by QID-space mappings, and snapshot epoch checks are not a full historical
consistency validation. The report traces stream blocks, not the physical
location of the parent directory's source entry or every metadata dependency.
Local labels are checked for state, type and tag; `score_verified` applies to
Venti payloads only. None of these fields proves file ownership, authenticity,
or that a snapshot is complete. A read or verification error exits nonzero and
may leave partial stdout or an output file; retain stderr and check exit status.

## Verify Reachable Data

`verify [PATH] [--output FILE]` walks the selected file or directory recursively;
the default path is `/`, which can include snapshots and archives. It emits one
JSON Lines entry per visited path and a final `summary`. `--output` creates a
new ASCII file and refuses to overwrite an existing one. For example:

```powershell
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 verify /active --output verify-active.jsonl
```

For files, verification reads every logical data block. For directories, it reads
the directory-entry and metadata streams and parses the reachable metadata. It
uses the normal reader's checks for stream entries and generations, local block
labels, Venti decoding and score integrity, sparse blocks, snapshot restrictions,
and directory cycles. It attempts independent siblings after an entry fails, but
an unreadable directory or metadata stream can prevent discovery of descendants.
Only the first read error in each stream is reported, so one error does not imply
that the remainder of that stream is sound. A directory's `ok` status describes
its own streams, not the status of its descendants; check the final summary.

Each entry has `status` `ok`, `warning`, or `error`, with `issues` and `warnings`
arrays. A `venti_arena_tail` warning means at least one verified Venti block for
that entry was found beyond the trailer's recorded end. The final summary counts
attempted entries (including entries that could not be opened), entries with
errors, and entries with warnings; undiscovered descendants cannot be counted. Exit status is
zero for `ok` or warnings-only results and nonzero if any entry fails. Warnings
also appear on stderr; preserve them. A failure opening the filesystem or starting
path can occur before a summary is written. Interrupted or failed output may be
partial; always check the exit status.

This is a reachable-data check, **not** a complete `fsck` or a repair tool. It
does not validate all possible format invariants, allocation ownership, orphaned
or free blocks, external Venti servers, or full snapshot history; local data
blocks have no independent content checksum here. A clean result does not prove
authenticity or completeness. The image is never modified, and large trees can
take considerable time to read.

## Tree And Bodyfile

`tree [PATH]` renders a recursive tree, including the starting path. Filenames
are JSON-quoted and ASCII-escaped so control characters cannot alter the display.
`bodyfile [PATH]` emits an eleven-field Sleuth Kit `mactime` bodyfile, with one
record per reachable file or directory. Both default to `/` and write to stdout;
`--output FILE` creates a new ASCII file without overwriting an existing file.
On Windows PowerShell, prefer `--output` to redirection, which may change the
encoding. For example, after generating `filesystem.body` above:

```powershell
mactime -b filesystem.body -y
```

Bodyfile fields map as follows: MD5 is `0` (not calculated); Meta is the raw
Fossil QID, not a Unix inode; mode contains the file/directory/link type and
the corresponding Unix-style permission bits; UID and GID are `4294967295`
(unknown placeholders, **not** Plan 9 owner/group IDs); size is the stream size;
access, modification and change times are the stored Fossil timestamps; creation
time is `0` (unknown). Fossil `ctime` is directory-entry change time, not file
creation. `mactime` may display the zero creation-time placeholder as an
unknown-date `b` event; it is not evidence of creation. Use `stat` or `walk` to
see the original Plan 9 user and group names and the full mode flags. QIDs may
not be unique across QID spaces or snapshots.

| MACB | Fossil field | Meaning |
| --- | --- | --- |
| `m` | `mtime` | Stored modification time. |
| `a` | `atime` | Stored access time. |
| `c` | `ctime` | Stored directory-entry change time, not creation time. |
| `b` | Not available | Birth/creation time is unknown; the bodyfile uses `0` as a placeholder. |

Fossil timestamps are stored as Unix seconds; their presence does not establish
that every access or change was recorded, or that the system clock was accurate.

For bodyfile names, `%` and `|` are percent-escaped for `mactime`. Control and
non-ASCII bytes are represented as `\xHH`, and original backslashes as `\\`,
so `mactime` does not turn a filename into multiple timeline lines. These
display escapes are reversible byte representations, not literal file names.
The commands follow reachable entries, including snapshots within the chosen
tree; they do not recover deleted entries. If traversal encounters inaccessible
or corrupt data, it exits nonzero and output may be incomplete, including an
already-created output file. Check the exit status before using an export.

## Snapshot Browsing

`snapshots [PATH]` searches directory metadata below `PATH` (default `/`) for
snapshot-marked directories and emits one JSON object per entry. It also searches
nonstandard locations, but stops descending when it reaches a snapshot, so nested
snapshot entries within another snapshot are not enumerated. The `entry_readable`
status means the directory's source entries could be opened; it does **not**
establish that every block in the snapshot is still available or consistent.
Results include the path, stored QID, modification time, and source epochs.
`unavailable` records identify directories that could not be inspected, including
expired snapshots. Discovery continues where possible and exits nonzero when
incomplete. An empty successful result means none were found in the searched
tree. Use `ls`, `walk`, `stat`, `hash`,
and `extract` with a reported path to examine its contents.

`compare BEFORE AFTER` compares two file paths or recursively compares two
directory paths, including a snapshot against `/active`. It emits JSON Lines for
added, removed, and modified relative paths; `.` denotes the specified root.
For files, it reads their bytes and compares SHA-256 digests; it separately lists
changed metadata fields. A type change is reported separately. It does not infer
renames or normalize QID spaces. No output and exit status zero means the compared
fields and content match. The complete trees are read before any results are
emitted, so unavailable or corrupt content makes the command fail rather than
reporting an incomplete tree as removed. Comparisons require memory proportional
to the number of entries and may read every file. For example, on an image with
a snapshot at `/snapshot/2026/1229/1200`:

```powershell
py -3 fossil.py IMAGE --offset BYTE_OFFSET ls /snapshot/2026/1229/1200
py -3 fossil.py IMAGE --offset BYTE_OFFSET compare /snapshot/2026/1229/1200 /active
```

Snapshot availability depends on retained epochs, local block labels and Venti
blocks. Only Venti arenas in the same image are supported. These commands do not
fully validate historical snapshot consistency, and a successful comparison is
not proof that either tree is complete or authentic.

## Deleted Data

`deleted` scans all free and closed data blocks, including blocks marked closed
but with inconsistent labels; `label_valid` flags the latter. It excludes bad,
active, and other label states. By default it emits nonzero blocks as JSON Lines.
With `--text` (UTF-8) or `--hex`, it emits blocks containing the supplied bytes,
including all-zero blocks if they match. Matching is confined to each block, so
patterns crossing block boundaries are not found. `matches` contains the first
128 overlapping block-relative byte offsets; `match_count` counts all matches.
Each result contains its data and label image offsets, raw label values, nonzero
byte count, and SHA-256 of the entire raw block. `block ADDRESS OUTPUT` exports
the corresponding complete block without overwriting an existing file.

Indexed Fossil metadata entries found in a candidate block are parsed and include
record byte offsets and lengths. A `metadata_error` indicates a metadata magic
was present but parsing failed; no record is recovered from that block. Results,
including metadata and names, are **unverified remnants**, not proof of deletion,
ownership, path, file size, completeness, or recoverability. Closed blocks can
still be needed by retained snapshots. Metadata may be stale, live in a snapshot,
or a false positive; ordinary deleted entries may have been zeroed. Blocks may
have been reused, and deleted content can also exist outside this scan's scope.
The scan does not reconstruct files or associate candidate blocks with paths.
It requires a valid header and superblock, but not a readable active root.
An uninterrupted full scan reads every selected block and may take some time.

File sizes come from the source stream; directory sizes are the byte length of
their directory stream, not counts of entries. Times are the original integer
Unix timestamps. `ctime` is Fossil directory-entry change time, not creation time.
QIDs and optional metadata are reported as stored, without applying QID-space
translation. An extraction interrupted by an error may leave a partial output;
remove or rename it before retrying and never treat it as a complete recovery.

## Scope And Limitations

This is a first revision, not a replacement for The Sleuth Kit or a validated
forensic suite. It traverses the active root and accessible snapshot paths,
checks stream generation and local block labels, supports indirect and sparse
streams, reads Venti arenas in the same image, and reports unavailable blocks
as errors. The deleted
scan identifies possible remnants, but cannot confirm deleted filenames or
reconstruct an unlinked file without a surviving, explicitly selected parent
stream. It cannot retrieve blocks from a separate Venti
server or image, fully validate historical snapshot consistency, carve file slack, or recover old roots
automatically. JSON output generated before an error may be incomplete;
check the process exit status. Raw free or closed blocks are not proof of deleted
file identity. Independently validate significant findings and record the tool
version, image hashes, commands, and output hashes in the case record.


## Format References

The supplied `Documents/The Plan 9 File Server.pdf` describes the earlier
Emelie/kfs file server, rather than Fossil's disk format. This implementation
also follows the public Plan 9 Fossil sources, especially
[pack.c](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/pack.c),
[vac.c](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/vac.c),
[source.c](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/source.c),
[vac.h](https://github.com/9fans/plan9port/blob/master/src/cmd/fossil/vac.h),
and [Venti's unwhack decoder](https://github.com/9fans/plan9port/blob/master/src/cmd/venti/srv/unwhack.c). 
`The Plan 9 File Server.pdf` and other documentation was sourced from [WinWorld](https://winworldpc.com/product/plan-9/1x).