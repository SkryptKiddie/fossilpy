# Plan 9 Forensic Artifacts

This guide identifies Plan 9 artifacts that may help reconstruct configuration,
user activity, execution, and persistence. Paths describe a running system's
namespace unless explicitly prefixed with `/active`. Plan 9 namespaces can
change path visibility and meaning between processes and machines.

## Image Validation

The examples marked **Present** were observed in `Plan9-resolved-flat.vmdk` at
Fossil byte offset `104890368`, under `/active`. A recursive `walk /active`
completed successfully and its path names were filtered for relevant artifacts;
selected directories were also listed for sizes. File contents were not examined
for this guide. The walk warned that a verified Venti block was found beyond the
arena trailer's recorded end; that warning does not establish when the block was
committed. The name filters are not an exhaustive identification of all evidence.

Presence does not establish execution, authenticity, or historical completeness.
File sizes describe the active view, not snapshots or deleted versions. Preserve
the source image, command output, timestamps, and warnings; avoid exposing
credentials or sensitive user content.

## Authentication And Accounts

| Path | Purpose and forensic value | Image observation |
| --- | --- | --- |
| `/adm/users` | File server user and group IDs, names, leaders, and members; not a password database. IDs are text in Fossil. | **Present:** `/active/adm/users`, 90 bytes. |
| `/adm/keys` | Default encrypted Plan 9 authentication key database on an authentication server; its location can be configured. Handle as sensitive evidence. | **Present:** `/active/adm/keys`, zero bytes; this does not establish that a populated database is available. |
| `/adm/netkeys` | Default encrypted SecureNet key database on an authentication server. | **Present:** `/active/adm/netkeys`, zero bytes. |
| `/adm/keys.who`, `/adm/netkeys.who` | Account contact information used by authentication administration. | **Present:** both are zero bytes. |
| `/lib/ndb/auth` | Authentication-server configuration, including `speaks for` relationships; may contain sensitive configuration. | **Present:** `/active/lib/ndb/auth`, 572 bytes. |
| `/mnt/keys` | Default live `keyfs` view of the authentication database; a served namespace, not necessarily a persistent disk directory. | Not established by an offline Fossil listing. |

An authentication server can be a different machine from the file server.
`/adm/users` does not prove that an account authenticated or that an equivalent
authentication-server account exists.

## Startup And Persistence

| Path | Purpose and forensic value | Image observation |
| --- | --- | --- |
| `/rc/bin/cpurc`, `/rc/bin/termrc` | CPU-server and terminal boot scripts; inspect commands, includes, and service startup conditions. | **Present:** both scripts. |
| `/rc/bin/cpurc.local`, `/rc/bin/termrc.local` | Optional installation-specific scripts; whether they run depends on the boot scripts and executable permissions. | Neither name appeared in the `/active/rc/bin/` listing. |
| `/cfg/<sysname>/cpurc`, `/cfg/<sysname>/termrc` | Optional machine-specific boot scripts; resolve the system name and boot path before attributing execution. | No `/active/cfg/` entry appeared in the active root listing. |
| `/usr/<user>/lib/profile` | Login-shell profile, read by `rc -l` when present; inspect configured commands and namespace changes. | **Present:** `/active/usr/glenda/lib/profile`, 890 bytes. |
| `/rc/lib/rcmain` | Default `rc` initialization script; inspect shell setup and profile handling. | **Present:** `/active/rc/lib/rcmain`. |
| `/rc/bin/service/`, `/rc/bin/service.auth/` | Service scripts that may be selected by listeners; a script's presence does not mean the service was enabled. | **Present:** both directories. |
| `/cron/<user>/cron` | Scheduled commands, including host and timing fields, when `auth/cron` is in use. | **Present:** `/active/cron/upas/cron`, 146 bytes; contents not examined. |
| `/lib/namespace` and referenced namespace files | Bind, mount, and import rules can reveal command search paths and remote sources. Namespace setup can vary per process. | **Present:** `/active/lib/namespace`. |
| `plan9.ini` on the PC boot FAT filesystem; `/cfg/pxe/<hex-digits>` for PXE | Boot configuration may identify kernels, root and authentication servers, and startup options. These paths can be outside Fossil. | Not validated by the Fossil listing. |

## Logs And Network Configuration

| Path | Purpose and forensic value | Image observation |
| --- | --- | --- |
| `/sys/log/auth`, `/sys/log/listen`, `/sys/log/ssh`, `/sys/log/telnet` | Potential authentication and service logs; records and retention depend on configuration. | **Present:** each active-view file is zero bytes. |
| `/sys/log/dns` | Potential DNS service activity. | **Present:** 62 bytes. |
| `/sys/log/mail`, `/sys/log/smtp`, `/sys/log/runq` | Potential mail delivery, SMTP, and queue activity. | **Present:** 724, 69, and 182 bytes respectively. |
| `/sys/log/httpd/` | Potential HTTP service logs; inspect individual files and their provenance. | **Present:** `log`, `pathstat`, and `url` are all zero bytes in the active view. |
| `/lib/ndb/local`, `/lib/ndb/common` | Network database; may identify hosts, addresses, services, and configured servers. Follow included database files. | **Present:** both files. |
| `/lib/ndb/auth` | Authentication relationships and configuration. | **Present:** 572 bytes. |

Empty logs, missing logs, or absent records do not prove that an activity did not
occur. A log entry or timestamp is evidence to corroborate, not proof by itself.

## User Activity And Execution

| Path | Purpose and forensic value | Image observation |
| --- | --- | --- |
| `/usr/<user>/` | Home directories can contain documents, scripts, executable programs, configuration, and application state. | **Present:** `/active/usr/glenda/`. |
| `/usr/<user>/acme.dump` | Acme's default saved or crash-dump window state, if created; can contain window names and text. | **Present:** `/active/usr/glenda/acme.dump`, 264 bytes; contents not examined. |
| `/mail/box/<user>/mbox` | Incoming mailbox; messages may preserve correspondence, addresses, and dates. | **Present:** `/active/mail/box/glenda/mbox`, 10,699 bytes; contents not examined. |
| `/mail/box/<user>/forward`, `/mail/box/<user>/pipeto` | Forwarding addresses and per-message delivery scripts can reveal routing and possible execution. | Neither appeared in the `/active/mail/box/glenda/` listing. |
| `/mail/queue/` | Pending outbound messages, depending on mail configuration. | **Present:** directory is empty in the active view. |
| `/usr/<user>/bin/rc/` | User-specific shell scripts; inspect their contents and references from profiles or other configuration. | **Present:** `/active/usr/glenda/bin/rc/` includes `pull`, `riostart`, and `screensize`. |
| `/usr/<user>/lib/plumbing` | User plumbing rules may reveal how selected text or messages are routed to applications. | **Present:** `/active/usr/glenda/lib/plumbing`, 89 bytes; contents not examined. |
| `/rc/bin/`, `/<architecture>/bin/`, user-owned executable directories | Scripts and binaries may reveal capabilities and configuration. Presence or execute permission alone does not prove execution. | **Present:** `/active/rc/bin/` and `/active/386/`. |

Do not assume a Unix-style persistent shell history exists. Check local shell
customizations, saved editor state, logs, documents, and other application data;
their absence is not evidence that no command ran.

## Historical And Non-Fossil Evidence

The image exposes `/snapshot/2026/` and `/archive/2026/`. Compare accessible
historical paths with `/active` using `snapshots`, `ls`, `stat`, and `compare`;
an observed path or size in the active tree does not describe every version.
Snapshot data can be missing or depend on Venti. Deleted or unallocated data
requires separate, qualified examination; the current `deleted` command reports
candidate blocks, not reconstructed files.

The image also has a Plan 9 `9fat` subpartition and an `nvram` subpartition in
its partition table. They are outside the Fossil `/active` tree and were not
parsed as files by this inventory. NVRAM can hold sensitive machine
authentication material; use appropriate evidence handling. `/env`, `/proc`,
`/net`, and served paths such as `/mnt/keys` are live namespace interfaces and
are not necessarily preserved on disk.

## Examination Notes

For example, inspect the confirmed profile and its block provenance without
changing the image:

```powershell
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 stat /active/usr/glenda/lib/profile
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 provenance /active/usr/glenda/lib/profile
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 hash /active/usr/glenda/lib/profile
py -3 fossil.py Plan9-resolved-flat.vmdk --offset 104890368 snapshots /snapshot
```

Use `extract` with a new output filename to preserve a file's bytes for further
analysis. A hash identifies the bytes read; it does not prove authenticity.
Check exit status and preserve stderr, especially Venti warnings. A partial
output file can remain after an error.

Fossil records access, modification, and directory-entry change times as Unix
seconds; the stored change time is not a birth time. The tool displays UTC,
but recorded times depend on the originating system's clock and behavior.
Compare timestamps with log content and snapshot context rather than treating
them as proof of execution or a complete activity history.

## Sources

- [Fossil file server](https://9p.io/magic/man2html/4/fossil)
- [Users and groups](https://9p.io/magic/man2html/6/users)
- [Authentication database](https://9p.io/magic/man2html/4/keyfs)
- [Boot scripts](https://9p.io/magic/man2html/8/cpurc)
- [PC boot configuration](https://9p.io/magic/man2html/8/plan9.ini)
- [Namespace configuration](https://9p.io/magic/man2html/6/namespace)
- [rc shell](https://9p.io/magic/man2html/1/rc)
- [Network service listeners](https://9p.io/magic/man2html/8/listen)
- [Scheduled commands](https://9p.io/magic/man2html/8/cron)
- [Network database](https://9p.io/magic/man2html/6/ndb)
- [Mailboxes and forwarding](https://9p.io/magic/man2html/1/mail)
- [Acme editor](https://9p.io/magic/man2html/1/acme)
- [Plumbing rules](https://9p.io/magic/man2html/6/plumb)