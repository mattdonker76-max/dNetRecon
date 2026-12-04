# CLAUDE.md — dScout (Network Recon Tool)

> Operating brief for Claude Code. Read this fully before writing code. The companion
> file `network-recon-schema-design.md` (in this repo) is the **authoritative data-model
> contract** — implement the schema exactly as specified there.

---

## 1. What this is

A **Windows 11 native desktop application** that scans networks (nmap and other recon
tools), correlates the results into a canonical device database, and produces
GRC/RMF-grade evidence and eMASS-ready exports. It is a multi-source *correlation engine*,
not a scan logger. The "why" and the full entity model live in
`network-recon-schema-design.md` — do not invent a schema; follow that one.

Author context: the maintainer is an RMF/ISSM practitioner. Terminology like ConMon,
POA&M, ACAS/STIG, eMASS, and enclave (NIPR/SIPR/DREN/COMPASS/MissionNet) is used
deliberately and correctly — preserve it.

---

## 2. Technology stack (fixed — do not substitute)

| Concern | Choice | Rationale |
|---|---|---|
| Language / runtime | **C# / .NET 8** | Matches existing toolchain; single-file publish. |
| UI framework | **WPF** | Native Win11 desktop; the only framework that publishes to a **truly portable single .exe**. (WinUI 3 is deferred to the installed version — it needs the Windows App SDK runtime and can't be a clean standalone exe.) |
| Database | **SQLite** via `Microsoft.Data.Sqlite` | Embedded, zero-install, bundles into the single file. |
| Data access | Lightweight — `Microsoft.Data.Sqlite` + Dapper, OR EF Core if migrations justify it. Prefer explicit SQL for the reconciliation queries. |
| Logging | **Serilog** (file sink + rolling) | See §6. |
| Excel export | **ClosedXML** | eMASS hardware-list xlsx. |
| Nmap | Shell out to external `nmap.exe`, parse XML output | See §5. |

Target framework: `net8.0-windows`. Platform: `win-x64` (add `win-arm64` later if needed).

---

## 3. Deliverable requirement: portable single .exe FIRST

The **first-priority build target** is a portable application that runs from a single
`.exe` with no installer and no external .NET runtime. Achieve this with a self-contained,
single-file publish:

```bash
dotnet publish src/NetRecon.App/NetRecon.App.csproj `
  -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true `
  -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:EnableCompressionInSingleFile=true
```

Requirements for portable mode:
- The published `.exe` must run on a clean Windows 11 box with **no .NET installed**.
- The SQLite native library must be embedded (`IncludeNativeLibrariesForSelfExtract`).
- **Portable data location:** by default, store the database and logs in a `data/`
  folder **next to the .exe**, not in `%APPDATA%`. Detect portable vs installed mode
  via a config flag or presence of a marker file. (The later installed version will use
  `%LOCALAPPDATA%\NetRecon\`.)
- No hard-coded absolute paths. Everything relative to the exe location in portable mode.

The **installed version comes later** — same codebase, add a WiX or Inno Setup / MSIX
installer and switch the data path to `%LOCALAPPDATA%`. Do not fork the code for it;
gate behavior on a runtime "deployment mode" setting.

---

## 4. Architecture — three decoupled layers

Mirror the layering in the schema doc so logic stays UI-independent and testable:

```
src/
  NetRecon.Core/        # data model, SQLite access, reconciliation engine, export mapping
  NetRecon.Ingest/      # one parser per source_type (nmap, arp/scapy, nessus/acas, ad/dns/dhcp)
  NetRecon.App/         # WPF UI (MVVM) — talks ONLY to Core via services
  NetRecon.Tests/       # xUnit — parsers + reconciliation logic
```

- **Core** and **Ingest** must have **zero UI dependencies** — they're the language-agnostic
  contract and must stay pure so logic is unit-testable and portable.
- Ingest parsers each emit the same normalized structure:
  `(identifiers[], observations[], ports[], vulns[], networkContext)`.
- UI is **MVVM** (WPF), binding to view-models that call Core services. No business logic
  in code-behind.
- Reconciliation (identifier precedence, current-best projection, merge logging) lives in
  Core and is covered by unit tests — it's the highest-risk logic in the app.

---

## 5. Nmap and external tools

- Nmap is an **external dependency**, invoked as `nmap.exe`; do not bundle it (licensing +
  size). On startup, detect nmap: check PATH, common install dirs, and a user-configurable
  path setting.
- If nmap is missing, **do not crash** — surface a clear, friendly message telling the user
  to install nmap or set its path, and disable active-scan features until resolved.
- Run scans with XML output (`-oX`) and parse the XML. Never scrape stdout text.
- Long scans run on a background thread/task with cancellation and progress reporting to
  the UI — never block the WPF dispatcher.

---

## 6. Error handling & logging standard (treat as a hard requirement)

Robust error handling is a first-class feature of this app, not an afterthought.

- **No silent failures. No empty `catch {}` blocks.** Every catch either handles
  meaningfully or logs + rethrows.
- **Global handlers:** wire `AppDomain.UnhandledException`,
  `Application.DispatcherUnhandledException`, and `TaskScheduler.UnobservedTaskException`
  to Serilog + a friendly error dialog. The app should never die with a raw stack trace.
- **Ingest is fault-tolerant per record:** when parsing a scan, a single malformed host
  must not abort the whole import. Wrap per-host parsing, log the failure with context
  (scan_run id, host, source file), and continue. Report a summary ("imported 240 hosts,
  3 skipped — see log").
- **Serilog** to a rolling file in the data folder (`data/logs/netrecon-.log`, daily
  rolling) plus a debug console sink in Debug builds. Log scan_run start/finish, record
  counts, reconciliation merges, and all exceptions with structured context.
- **User-facing errors are actionable:** say what failed and what to do, not "an error
  occurred." Distinguish expected conditions (nmap missing, file locked, empty scan) from
  unexpected bugs.
- Validate all external input (scan files, user paths) before use.

---

## 7. First milestone (build this first, in order)

1. Solution + project scaffold (§4 structure), git-init if not already, `.gitignore` for
   .NET.
2. **Core:** SQLite schema creation/migration implementing `network-recon-schema-design.md`
   (device, scan_run, identifier, observation, port_service, vulnerability,
   network_context, merge_log). Include the `authorized_baseline` table for rogue-device
   detection.
3. **Ingest:** nmap XML parser → normalized structure. Unit-tested against a sample nmap
   `-oX` file (create a fixture).
4. **Core:** reconciliation engine v1 — identifier precedence (serial > mac > fqdn >
   hostname > ip), attach-or-create device, write merge_log. Unit-tested.
5. **App:** minimal WPF window — import an nmap XML file, run reconciliation, show the
   device list in a grid with last_seen / status / best_ip / best_hostname / open-port
   count. Detail pane showing a device's observations and ports.
6. **Publish** the portable single-file exe (§3) and confirm it runs on a clean profile.

Stop and summarize after the milestone runs end-to-end. Do not build the full multi-source
pipeline or eMASS export until the nmap → reconcile → view loop is proven.

**Milestone 2 (after milestone 1 is confirmed):** implement the full device list view per
schema doc §7 — subnet grouping with numeric IP sort, sortable columns, search, the
freshness window (fresh/stale/missing computed in Core), scan-over-scan delta, and the
rogue/baseline column + filter. §7.5 items are explicitly deferred; design for them,
don't build them.

---

## 8. Conventions

- Nullable reference types **on**; treat warnings as errors in Core/Ingest.
- Async for all I/O; cancellation tokens on scans and imports.
- Keep the DDL SQLite-clean but portable in spirit (UUIDs as TEXT, ISO-8601 timestamps).
- Commit in small, working increments with clear messages. The workspace is git-tracked so
  changes are always recoverable.
- When something in this brief conflicts with the schema doc, the **schema doc wins** for
  data-model questions; ask before diverging on architecture.

---

## 9. Decisions made in milestone 1 (2026-12-02)

Recorded so they are not relitigated by accident. Ask Matt before reversing any of them.

- **Product name: dScout** (exe `dScout.exe`; renamed from dNetRecon on 2026-12-03); code projects, namespaces and the `%LOCALAPPDATA%\NetRecon` data folder stay `NetRecon` so existing databases keep working.
- **Built-in ping/ARP sweep added as an ingest source** (`NetRecon.Ingest/Sweep`), recorded as
  `source_type = 'arp'`, so the app discovers devices with one click before nmap is installed.
  Guard rails are deliberately not configurable: attached networks only, RFC 1918 only, at most
  a /22 (larger is narrowed to this PC's /24), TCP connect only, never elevates. Reverse-DNS
  names are recorded with `source_type = 'dns'` so naming authority ranks them correctly.
- **`merge_log.action` extended** beyond merge / split / manual_override with `create`, `attach`
  and `ambiguous`, so every identity decision is auditable, not only merges. `merge_log` also
  carries `scan_run_id`.
- **IP-only matches are allowed but logged as weak.** "Never merge on IP alone" is enforced as:
  a candidate is rejected whenever its hardware identifiers (serial, asset tag, MAC) contradict
  the sighting's. An IP or hostname match is accepted only with no contradiction, and the
  merge_log rationale says "Weak match". Without this, every routed nmap scan (which sees no
  MACs) would duplicate every device.
- **Ambiguous matches** (several devices at the same precedence) attach to the oldest device and
  log `ambiguous` with the others in `merged_device_id` for analyst review.
- **`network` is free text, not an enum.** NIPR / SIPR / DREN / COMPASS / MissionNet are the
  expected values, but home and lab use need others (the default is `LOCAL`).
- **Open ports:** from the latest nmap run when one exists, else the latest run that recorded
  ports. The sweep records only open ports; a 700 ms connect timeout is not evidence of closed.
- **Data access:** plain `Microsoft.Data.Sqlite` with explicit SQL (no Dapper/EF yet).
- **MAC vendors:** the IEEE `oui.csv` is downloaded on request into the data folder, not shipped.
- **Raw artifacts:** imported XML is copied into `data/artifacts/`; sweep results are written as
  JSON there. Both are hashed (SHA-256) into `scan_run`.

## 10. Decisions made in the 0.2 small wins (2026-12-02)

- **Typed targets** (`Core/Model/ScanTarget.cs`): single IP, CIDR, `a.b.c.x-y` and full-address
  ranges, comma separated. Public (non-RFC 1918) addresses only when the operator ticks "I am
  authorized to assess this target"; the box is unticked by default, never saved in settings,
  and clears when the target text changes. The tick is stored in `scan_run.authorization_attested`
  (who and when are the run's operator and started_at). Loopback, link-local, multicast, 0/8 and
  240/4 are always refused. Caps: sweep 1,024 addresses, nmap a /16.
- **Routed targets** get ping plus the TCP check, no ARP and no MACs. With port checks on, a
  routed host that ignores ping is still found if a common port answers (`discovered_by = tcp`).
- **nmap typed targets** are passed with `-iL`; the target list file is kept in `artifacts/`.
- **Manual inventory editing** (`Core/Inventory`): 38 fields from FedRAMP IIW, CM-8, IR 8011-2
  and the eMASS hardware list, listed in `InventoryFields.All`. Each save is a `scan_run` of
  source `manual` plus one append-only observation per changed field, and a `manual_override`
  merge_log row. A manual value outranks every scanner in the projection. Revert appends an
  observation with a NULL value; the latest manual observation per attribute decides.
  Asset tag and serial are also written as `manual` identifiers, and a value already held by
  another device in the same network is refused (no duplicate accounting).
- **Schema v2** adds `scan_run.authorization_attested`, device projection columns `asset_name`,
  `manufacturer`, `model`, `edited_fields`, the `export_log` table, and recreates the
  `export_mapping` view to prefer the asset name.
- **Scan-target export** (`Core/Exports/TargetListExport.cs`): one IPv4 per line, numeric order,
  no duplicates, UTF-8 without BOM, CRLF. Optional `-hostnames` file. Every export goes to
  `export_log` with its filter and SHA-256.
- **Branding:** vector DCW eye in the header and full emblem in About (`Controls/DcwEye.cs`,
  dScribe geometry, rounder lid). The pupil follows the cursor anywhere on screen by polling
  `GetCursorPos` about 30 times a second (no hooks); it blinks every 4 to 7 seconds and on any
  mouse click, and stays still when Windows animations are off. Wordmark in Tektur SemiBold,
  embedded with its OFL licence (shown under About, Third-party notices). Version 0.2.0.
- **eMASS templates:** blank, header-only copies in `docs/templates/emass/`; sample rows are kept
  only in the git-ignored `local-only/`.

## 11. Decisions made in milestone 2 (0.3, 2026-12-02)

- **Freshness** (`Core/Inventory/Freshness.cs`), computed, never stored: *New* = first seen in the
  latest scan covering its address, with an earlier covering scan (so a network's first scan is not
  all new). *Missing* = seen in the previous covering scan, not the latest. Otherwise *Active* if
  last seen within the window, else *Stale*. A scan covers a device when its address is inside the
  scan's `target_scope` ranges (`ScanTarget.TryGetRanges`) or the scan saw it. Window 7 / 30 / 90,
  default 30, saved in settings. `device.status` keeps only retired / decommissioned meaning.
- **Per-scan IP and MAC**: the reconciler now writes `ipv4` and `mac` observations per sighting,
  because identifiers only keep the latest; scans before 0.3 fall back to the current IP.
- **Approved list** (`Core/Inventory/ApprovedList.cs`, table `authorized_baseline`): label is
  **NOT APPROVED**, not "rogue" (Matt's call). Match order serial, asset tag, MAC, FQDN, hostname;
  hostnames count (enterprise hostnames are controlled; Matt's call) but show "Approved (hostname)".
  IP is never accepted. With no list for a network nothing is judged (shown as "-"). Approve-by-
  device picks the strongest identifier and skips randomized MACs. Schema v3 adds `added_by` and
  the append-only `baseline_log`.
- **Scan comparison** (`Core/Analysis/ScanComparison.cs`): new / missing only inside both scans'
  targets; ports compared only when both scans recorded ports; CSV export via `Csv.Escape`.
- **Exports** (`Core/Exports/InventoryExports.cs`): ClosedXML (MIT). The eMASS templates are
  embedded resources from `docs/templates/emass/`, filled by header name and their Excel table
  resized. FedRAMP IIW is generated with the 25 Appendix M column names. The report is HTML that
  prints to PDF (no PDF library). Cells are written as text, never formulas. All go to `export_log`.
- **Subnet grouping** is by /24. It is applied after the window's first layout: grouping set
  earlier leaves WPF DataGrid star columns at zero width.
- **One copy per data folder** (`SingleInstance.cs`): a second launch brings the first forward.

## 12. Publishing decisions (2026-12-04)

- Licence: **MIT**, copyright Donker Cyber Works (`LICENSE`). Tektur keeps its own OFL licence.
- CI: `.github/workflows/tests.yml` builds the app and runs the tests on windows-latest for every push to main; the README shows its badge.
- Releases: the portable `dScout.exe` from `tools/publish.ps1` is attached to a GitHub release per version, with its SHA-256 in the release notes.
- `docs/screenshot.png` must only ever show fictional lab data (10.10.20.0/24, LAB network), never a real network.
