# dScout

[![tests](https://github.com/mattdonker76-max/dScout/actions/workflows/tests.yml/badge.svg)](https://github.com/mattdonker76-max/dScout/actions/workflows/tests.yml) [![licence: MIT](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

**Network discovery and device correlation for Windows 11, built for RMF / ConMon evidence.**

*Formerly named dNetRecon.*

![dScout showing a fictional lab network: 15 devices with freshness counts, a missing workstation, and a new Raspberry Pi flagged as not on the approved device list](docs/screenshot.png)

*The screenshot uses a fictional lab network (10.10.20.0/24).*

Most network scanners just log what they saw. dScout is a **correlation engine**. The same machine shows up in many tools at different times: an nmap scan, a ping/ARP sweep, later ACAS and Active Directory. dScout merges those sightings into **one canonical device record** and keeps a record of *which tool said what, and when*.

That's the question an assessor asks: *"How do you know this asset is still on the boundary, and when was it last confirmed?"* Here the answer comes from the database instead of from memory.

## Getting started

1. Download `dScout.exe` from the [latest release](https://github.com/mattdonker76-max/dScout/releases/latest). It is one portable file: no installer, and no .NET to install. Runs on Windows 10 or 11 (x64).
2. Put it in a folder you can write to, such as Documents or a USB drive. dScout keeps its database, logs and exports in a `data` folder next to the exe and changes nothing else on the PC.
3. Double-click it. Until the exe is code-signed, Windows SmartScreen may show "Windows protected your PC": choose **More info**, then **Run anyway**. You can check the download first against the SHA-256 in the release notes (`Get-FileHash dScout.exe` in PowerShell).
4. Choose **Quick scan** to sweep the network you're connected to. **Only scan networks you own or are authorized to assess.**
5. Optional: install [nmap](https://nmap.org/download.html) for deeper scans (services and OS detection). dScout finds it automatically.

## What it does

- **One-click discovery, no install needed.** A built-in ping and ARP sweep of the network you're connected to. ARP also finds devices that ignore ping, such as phones, IoT gadgets and firewalled PCs. It needs no admin rights and no packet driver.
- **Typed targets.** Scan a single address, a network (`10.20.0.0/24`) or a range (`10.20.0.1-50`), several at once. Addresses beyond this PC's networks get ping and TCP checks (no MAC addresses).
- **nmap integration.** It imports any `nmap -oX` file, or runs nmap for you if it's installed, against a connected network or a typed target of up to a /16. nmap is optional; the app works without it.
- **Inventory editing.** Set the asset name, role, manufacturer, model, serial, owner, location, boundary, end-of-life and the other fields an RMF inventory needs (FedRAMP Integrated Inventory Workbook, NIST SP 800-53 CM-8, the eMASS hardware list). Edits are stored as append-only `manual` observations with who and when, outrank every scanner, show a ✎ marker, and can be reverted. See [docs/inventory-requirements.md](docs/inventory-requirements.md).
- **Freshness.** Every device is **new**, **active**, **stale** or **missing**, with a 7, 30 or 90-day window (7 matches CISA BOD 23-01). New and missing are judged from scan coverage, so a smaller scan never makes devices look missing. Devices can be grouped by subnet.
- **Scan comparison.** Pick two scans and see what appeared, what went missing, and what changed: IP (with the same MAC), name, OS, open ports. Exports to CSV.
- **Approved device list (NIST SP 800-53 CM-8(3)).** Anything that matches nothing on the list is flagged **NOT APPROVED**. Entries match on serial, asset tag, MAC, FQDN or hostname (never IP), come from a CSV, an eMASS hardware list or "approve all current devices", and every change is logged with who and when.
- **Inventory exports.** FedRAMP Integrated Inventory Workbook (SSP Appendix M, 25 columns), eMASS hardware and software lists filled from the eMASS templates, and a printable HTML report.
- **Scan-target export.** Hands the discovered addresses to a vulnerability scanner as plain text, one IP per line (Nessus, ACAS / Tenable.sc, OpenVAS, Qualys), with filters and an optional hostname list. Every export is logged with a SHA-256 hash.
- **Reconciliation engine.** Sightings are matched to known devices by identifier precedence: serial, then MAC, then FQDN, then hostname, then IP. Two different MAC addresses always mean two different devices, so an IP address that DHCP has handed to another machine can never merge them. Matches that hit more than one device are flagged for an analyst.
- **Auditable decisions.** Every create, attach and ambiguous match writes a `merge_log` row with its reasoning, viewable per device.
- **Append-only evidence.** Observations are never updated in place. Each scan keeps its raw output (XML or JSON) with a SHA-256 hash.
- **Current-best view with source authority.** Hostnames prefer AD over DNS over nmap. The OS prefers a high-confidence nmap match over Nessus over AD. Open ports come from the latest scan only.
- **Triage.** Manufacturer from the IEEE MAC registry, flags for randomized (private) MACs and virtual machines, and a device-role guess (server, workstation, network, printer, appliance).
- **Enclave scoping.** Devices are never merged across networks such as NIPR, SIPR, DREN or LAB.
- **Portable.** One self-contained `.exe` with its data stored in a folder beside it. It runs from a USB stick on a machine without .NET installed.

## Built-in safety limits

- The **connected-network** sweep only covers **private (RFC 1918) networks this PC is directly connected to**, up to about 1,000 addresses. Larger networks are narrowed to this PC's /24.
- A **typed target** may include public addresses only after the operator ticks *"I am authorized to assess this target"*. The box starts unticked every time and clears whenever the target changes, and the attestation is recorded with the scan. Loopback, link-local, multicast and reserved space are always refused. The built-in sweep takes at most 1,024 addresses; nmap up to a /16.
- The sweep uses ordinary TCP connections only, with no raw packets and no elevation.

**Only scan networks you own or are authorized to assess.**

## Architecture

```
src/
  NetRecon.Core/     data model, SQLite schema, reconciliation engine, projection, queries (no UI)
  NetRecon.Ingest/   one source per input: nmap XML parser, nmap runner, built-in ping/ARP sweep
  NetRecon.App/      WPF desktop app (MVVM); talks only to Core and Ingest
tests/
  NetRecon.Tests/    xUnit: parser, reconciliation rules, projection, model
```

The data model is specified in [network-recon-schema-design.md](network-recon-schema-design.md): `device`, `scan_run`, `identifier`, `observation`, `port_service`, `vulnerability`, `network_context`, `merge_log` and `authorized_baseline`, plus an `export_mapping` view shaped for the eMASS hardware list.

| Area | Choice |
|---|---|
| Language | C# / .NET 8 |
| UI | WPF (MVVM with CommunityToolkit.Mvvm), DCW dark theme |
| Storage | SQLite (Microsoft.Data.Sqlite), WAL, schema versioned |
| Logging | Serilog, daily rolling files in the data folder |
| Spreadsheets | ClosedXML (MIT) |
| Tests | xUnit, 119 tests, a few seconds to run |

## Building

Requirements: Windows 10 or 11 x64 and the .NET 8 SDK or later.

```powershell
dotnet test tests\NetRecon.Tests                 # run the tests
dotnet run --project src\NetRecon.App            # run the app
tools\publish.ps1                                # build the portable single-file exe into .\publish
```

## Roadmap

- **Next:** Wireshark capture import (metadata only), Masscan, DHCP and AD imports, then ACAS / Nessus import with a scan-coverage check (devices discovered but never vulnerability-scanned).

## Development history

- **August 2026:** the design came first. The project brief (CLAUDE.md) and the data model (
etwork-recon-schema-design.md) were written to cover RMF / ConMon inventory needs before any code.
- **December 2026:** built and published, from milestone 1 (scanning, nmap import, reconciliation) through version 0.3 (freshness, scan comparison, approved-device list, FedRAMP and eMASS exports). The commit history covers all of the code.
- **3 December 2026:** renamed from dNetRecon to dScout.

## Licence

[MIT](LICENSE).

The wordmark is set in [Tektur](https://github.com/hyvyys/Tektur), used under the SIL Open Font License 1.1 (`src/NetRecon.App/Assets/Fonts/OFL.txt`).

Published by Donker Cyber Works.
