# dNetRecon

**Network discovery and device correlation for Windows 11, built for RMF / ConMon evidence.**

Most network scanners just log what they saw. dNetRecon is a **correlation engine**. The same machine shows up in many tools at different times: an nmap scan, a ping/ARP sweep, later ACAS and Active Directory. dNetRecon merges those sightings into **one canonical device record** and keeps a record of *which tool said what, and when*.

That's the question an assessor asks: *"How do you know this asset is still on the boundary, and when was it last confirmed?"* Here the answer comes from the database instead of from memory.

## What it does

- **One-click discovery, no install needed.** A built-in ping and ARP sweep of the network you're connected to. ARP also finds devices that ignore ping, such as phones, IoT gadgets and firewalled PCs. It needs no admin rights and no packet driver.
- **nmap integration.** It imports any `nmap -oX` file, or runs nmap for you if it's installed. nmap is optional; the app works without it.
- **Reconciliation engine.** Sightings are matched to known devices by identifier precedence: serial, then MAC, then FQDN, then hostname, then IP. Two different MAC addresses always mean two different devices, so an IP address that DHCP has handed to another machine can never merge them. Matches that hit more than one device are flagged for an analyst.
- **Auditable decisions.** Every create, attach and ambiguous match writes a `merge_log` row with its reasoning, viewable per device.
- **Append-only evidence.** Observations are never updated in place. Each scan keeps its raw output (XML or JSON) with a SHA-256 hash.
- **Current-best view with source authority.** Hostnames prefer AD over DNS over nmap. The OS prefers a high-confidence nmap match over Nessus over AD. Open ports come from the latest scan only.
- **Triage.** Manufacturer from the IEEE MAC registry, flags for randomized (private) MACs and virtual machines, and a device-role guess (server, workstation, network, printer, appliance).
- **Enclave scoping.** Devices are never merged across networks such as NIPR, SIPR, DREN or LAB.
- **Portable.** One self-contained `.exe` with its data stored in a folder beside it. It runs from a USB stick on a machine without .NET installed.

## Built-in safety limits

The built-in sweep only scans **private (RFC 1918) networks this PC is directly connected to**, up to about 1,000 addresses. Larger networks are narrowed to this PC's /24. It uses ordinary TCP connections only, with no raw packets and no elevation. **Only scan networks you own or are authorized to assess.**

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
| Tests | xUnit, 58 tests, about a second to run |

## Building

Requirements: Windows 10 or 11 x64 and the .NET 8 SDK or later.

```powershell
dotnet test tests\NetRecon.Tests                 # run the tests
dotnet run --project src\NetRecon.App            # run the app
tools\publish.ps1                                # build the portable single-file exe into .\publish
```

## Roadmap

- **Milestone 2:** freshness window (fresh / stale / missing), scan-over-scan comparison (new, missing, changed), authorized-baseline import with a rogue-device filter, and subnet grouping.
- **Later:** ACAS/Nessus, AD, DNS and DHCP ingest, and eMASS hardware-list export.

## Licence

Not yet chosen. All rights reserved until then.

Published by Donker Cyber Works.
