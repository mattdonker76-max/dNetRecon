# Network Recon Tool — Data Model & Schema Design

**Version:** 0.2 (adds §7 — device list view UI spec)
**Author:** Claude + Matt
**Purpose:** The language-agnostic contract that both the Python prototype and the eventual C# port implement. This document defines *what the database is*, not *how the UI looks*.

---

## 1. Design premise

This is not a scan logger — it's a **multi-source device correlation engine** that produces GRC-grade evidence. The distinction that drives every decision below:

> The same physical/virtual asset will be seen by four different tools (nmap, passive ARP/scapy, ACAS/Nessus, AD/DNS/DHCP), at different times, with different levels of authority. The database's job is to collapse those sightings into **one canonical device record** while never discarding *who told us what, and when*.

That last clause is the whole game for RMF. When an assessor asks "how do you know this host is still on the boundary and when was it last confirmed," the answer has to come from the data model, not from your memory. So the core architecture is **append-only observations projected into a current-best view**, never destructive overwrite.

Three principles fall out of this:

1. **Observations are immutable.** A scan asserts facts at a point in time. We never update a fact in place — we record a new observation. "Current truth" is *computed*, not stored as the primary record.
2. **Identity is earned, not assumed.** Two sightings become one device only when identifiers match under an explicit precedence rule — and every merge is logged so it's defensible.
3. **Source authority is explicit.** AD is authoritative for hostname/ownership; nmap is authoritative for open ports; ACAS is authoritative for vulns. The "current best" projection ranks sources per attribute rather than trusting whoever wrote last.

---

## 2. Entity overview

```
                         ┌─────────────────┐
                         │   scan_run      │  every ingestion event
                         │  (the evidence  │  (nmap/arp/acas/ad/dns/dhcp)
                         │   anchor)       │
                         └────────┬────────┘
                                  │ 1
                                  │
                                  │ *
        ┌────────────┐      ┌─────┴────────┐      ┌──────────────┐
        │ identifier │◄─────┤ observation  ├─────►│ port_service │
        │ (MAC, IP,  │  *   │ (a fact from │  *   │ (proto/port/ │
        │  FQDN...)  │      │  one scan)   │      │  svc/version)│
        └─────┬──────┘      └──────┬───────┘      └──────────────┘
              │ *                  │ *
              │                    │
              │ 1        resolves  │
        ┌─────┴──────────────────┴─────┐        ┌────────────────┐
        │          device              │───────►│ vulnerability  │
        │  (canonical identity +       │  *     │ (ACAS/Nessus,  │
        │   current-best projection)   │        │  CVE/CVSS)     │
        └───────┬──────────────────────┘        └────────────────┘
                │ 1
        ┌───────┴────────┐   ┌──────────────┐   ┌──────────────────┐
        │ network_context│   │ merge_log    │   │ export_mapping   │
        │ (AD/DNS/DHCP:  │   │ (audit of    │   │ (eMASSter / eMASS│
        │  FQDN, OU,     │   │  reconcile   │   │  hardware asset  │
        │  owner, lease) │   │  decisions)  │   │  projection)     │
        └────────────────┘   └──────────────┘   └──────────────────┘
```

---

## 3. Core tables

### 3.1 `device` — canonical identity

The stable surrogate that survives across scans. Most descriptive fields here are a **materialized current-best projection** (recomputed from observations), not hand-entered truth.

| Column | Type | Notes |
|---|---|---|
| `device_id` | UUID / INTEGER PK | Internal surrogate. Never an IP or MAC. |
| `network` | ENUM | Owning enclave: NIPR / SIPR / DREN / COMPASS / MissionNet. Scopes reconciliation — never merge across enclaves. |
| `authorization_boundary` | TEXT | System/ATO boundary this asset belongs to. |
| `status` | ENUM | active / stale / retired / decommissioned. |
| `first_seen` | TIMESTAMP | Earliest observation across all sources. |
| `last_seen` | TIMESTAMP | Most recent observation across all sources. |
| `best_hostname` | TEXT | Projected (AD/DNS-authoritative). |
| `best_fqdn` | TEXT | Projected. |
| `best_primary_ip` | INET | Projected (most-recent active lease/scan). |
| `best_mac` | MACADDR | Projected (strongest stable identifier). |
| `best_os` | TEXT | Projected across nmap osmatch / AD OS attr / Nessus. |
| `best_os_confidence` | INT | 0–100. |
| `device_role` | TEXT | server / workstation / network / printer / appliance / unknown. |
| `is_virtual` | BOOL | eMASS hardware-list field. |
| `is_public_facing` | BOOL | eMASS field. |
| `notes` | TEXT | Analyst annotations (the one field that *is* hand-authored). |

> **Why "best_*" columns are a projection, not the source of truth:** they exist for fast querying/UI, but they are always rederivable from `observation` + source-authority rules. If the reconciliation logic changes, you rebuild the projection — you never lose data.

### 3.2 `scan_run` — the evidence anchor

Every ingestion is a run. This is what makes ConMon freshness provable.

| Column | Type | Notes |
|---|---|---|
| `scan_run_id` | UUID PK | |
| `source_type` | ENUM | nmap / arp / scapy / nessus / acas / ad / dns / dhcp / manual. |
| `tool_version` | TEXT | e.g. `nmap 7.94`. Provenance. |
| `operator` | TEXT | Who ran it (or "scheduled"). |
| `network` | ENUM | Enclave scanned. |
| `target_scope` | TEXT | CIDR(s) / target file. |
| `started_at` / `completed_at` | TIMESTAMP | |
| `raw_artifact_ref` | TEXT | Path/hash of the raw XML/CSV/JSON kept for audit (never parsed-and-discarded). |
| `raw_artifact_sha256` | TEXT | Integrity of the source evidence. |

### 3.3 `identifier` — the reconciliation crux

The many identifiers a device presents over time. This table is *how* two sightings become one device.

| Column | Type | Notes |
|---|---|---|
| `identifier_id` | UUID PK | |
| `device_id` | FK → device | Nullable until reconciled. |
| `id_type` | ENUM | mac / ipv4 / ipv6 / hostname / fqdn / netbios / ad_dn / serial / asset_tag. |
| `value` | TEXT | Normalized (lowercased FQDN, canonical MAC). |
| `source_type` | ENUM | Where this identifier came from. |
| `confidence` | INT | 0–100. |
| `first_seen` / `last_seen` | TIMESTAMP | IP identifiers churn (DHCP); MAC/serial persist. |

**Identifier precedence for merging (strongest → weakest):**

1. `serial` / `asset_tag` — hardware-unique, authoritative when present.
2. `mac` — strong, but beware virtualization/NIC teaming/randomization.
3. `ad_dn` / `fqdn` — authoritative naming from directory services.
4. `netbios` / `hostname` — good, but collisions and renames happen.
5. `ipv4` / `ipv6` — **weakest**; ephemeral under DHCP. Never merge on IP alone.

### 3.4 `observation` — immutable facts

The append-only heart. One row = "in scan_run R, device D was asserted to have attribute A = value V." Never updated after insert.

| Column | Type | Notes |
|---|---|---|
| `observation_id` | UUID PK | |
| `scan_run_id` | FK → scan_run | When/how observed. |
| `device_id` | FK → device | Resolved at ingest (or post-reconcile). |
| `observed_at` | TIMESTAMP | Usually inherits scan_run, but per-host timing kept when available. |
| `attribute` | TEXT | hostname / os / state(up-down) / role / etc. |
| `value` | TEXT | |
| `confidence` | INT | 0–100, source-supplied where available. |

> Ports, services, and vulns are high-volume structured observations, so they get their own typed tables (below) rather than being crammed into the generic `attribute/value` shape — but they follow the same immutable, scan_run-anchored discipline.

### 3.5 `port_service` — open ports & service fingerprints

| Column | Type | Notes |
|---|---|---|
| `port_service_id` | UUID PK | |
| `scan_run_id` | FK → scan_run | Service freshness. |
| `device_id` | FK → device | |
| `protocol` | ENUM | tcp / udp / sctp. |
| `port` | INT | |
| `state` | ENUM | open / filtered / closed / open\|filtered. |
| `service_name` | TEXT | e.g. `https`. |
| `product` | TEXT | e.g. `Apache httpd`. |
| `version` | TEXT | |
| `cpe` | TEXT | Ties to vuln matching. |
| `banner` | TEXT | Raw service banner. |

### 3.6 `vulnerability` — ACAS/Nessus findings

| Column | Type | Notes |
|---|---|---|
| `vuln_id` | UUID PK | |
| `device_id` | FK → device | |
| `scan_run_id` | FK → scan_run | |
| `plugin_id` | TEXT | Nessus/ACAS plugin. |
| `cve` | TEXT[] | Zero or more CVEs. |
| `severity` | ENUM | I / II / III / IV (DISA cat) or Critical–Info. |
| `cvss_base` | NUMERIC | |
| `title` | TEXT | |
| `first_detected` / `last_detected` | TIMESTAMP | Drives POA&M aging. |
| `status` | ENUM | open / mitigated / false_positive / risk_accepted. |
| `poam_ref` | TEXT | Link to POA&M item in eMASS. |

### 3.7 `network_context` — directory / naming authority

| Column | Type | Notes |
|---|---|---|
| `network_context_id` | UUID PK | |
| `device_id` | FK → device | |
| `scan_run_id` | FK → scan_run | AD/DNS/DHCP pull. |
| `fqdn` | TEXT | |
| `ad_distinguished_name` | TEXT | |
| `ad_ou` | TEXT | Org unit → ownership/custodian. |
| `dns_records` | JSON | A/PTR/CNAME as seen. |
| `dhcp_lease_expiry` | TIMESTAMP | |
| `owner_custodian` | TEXT | From AD attributes where available. |

### 3.8 `merge_log` — reconciliation audit trail

Defensibility. Every merge/split of device records is recorded so you can explain (or reverse) any identity decision.

| Column | Type | Notes |
|---|---|---|
| `merge_log_id` | UUID PK | |
| `action` | ENUM | merge / split / manual_override. |
| `surviving_device_id` | FK → device | |
| `merged_device_id` | UUID | The record that was absorbed. |
| `matched_on` | ENUM | Which identifier precedence rule triggered it. |
| `decided_by` | TEXT | rule-engine / analyst name. |
| `decided_at` | TIMESTAMP | |
| `rationale` | TEXT | |

### 3.9 `export_mapping` — eMASSter / eMASS hardware-asset projection

A view (or materialized table) that shapes canonical devices into the exact fields the eMASS hardware asset list / eMASSter API loader expects — so export is a projection, not a bespoke report each time.

Typical target fields: asset name, IP address, MAC address, is_virtual, public_facing, OS/version, approval status, in_latest_scan, baseline config. This is the boundary where "our internal model" meets "what eMASS ingests," and keeping it as an explicit mapping means eMASS field changes touch one place.

> **Open item:** confirm whether we target the eMASS **REST API hardware baseline** endpoint (eMASSter's lane) or the **bulk-load spreadsheet** format — or both. This decides whether `export_mapping` emits JSON payloads or an xlsx. Salvageable from dScout's existing eMASS Excel export either way.

---

## 4. The reconciliation flow (ingest pipeline)

```
raw scan file (nmap XML / Nessus / AD export / DHCP leases)
      │
      ▼
[1] parse → normalized identifiers + typed observations
      │        (reuse dScout's nmap parser here)
      ▼
[2] scope to enclave (network) — NEVER match across enclaves
      │
      ▼
[3] identity resolution:
      • extract candidate identifiers from the scan
      • look up existing devices by identifier precedence
        (serial > mac > fqdn/ad_dn > hostname > ip)
      • MATCH  → attach observations to existing device_id
      • AMBIGUOUS (matches 2 devices) → flag for merge, log it
      • NO MATCH → create new device, seed identifiers
      │
      ▼
[4] append observations / ports / vulns / context (immutable)
      │
      ▼
[5] recompute current-best projection for touched devices
      │        (source-authority ranking + recency)
      ▼
[6] recompute staleness: last_seen vs ConMon window → status
```

**Current-best projection rules (per attribute):**

| Attribute | Authoritative source order |
|---|---|
| hostname / fqdn | AD → DNS → nmap → netbios |
| primary_ip | most recent active DHCP lease → most recent scan |
| mac | most recently confirmed stable MAC |
| os | nmap osmatch (high conf) → Nessus → AD OS attr |
| open ports | latest nmap run only |
| vulns | latest ACAS/Nessus run |

---

## 5. GRC / ConMon evidence the model must answer on demand

The schema is designed so each of these is a query, not a manual effort:

- **"When was this asset last confirmed on the boundary?"** → `device.last_seen`, broken down by source in `observation`/`scan_run`.
- **"Which assets are stale (outside ConMon cadence)?"** → `status = 'stale'`, derived from `last_seen` vs the configured window.
- **"Show me the full scan history for this host."** → `observation` joined to `scan_run`, with raw artifact refs.
- **"How did you decide these two sightings are the same box?"** → `merge_log`.
- **"What's on this host and is it patched?"** → `port_service` + `vulnerability`, each with its own freshness.
- **"Give me the eMASS hardware list."** → `export_mapping`.

---

## 6. Portability for the C# port

To keep the eventual Claude Code → C# port mechanical, the Python build separates cleanly into three layers, and **only the bottom two are language-agnostic contracts this document governs**:

1. **Parsers** (`ingest/`) — one module per source_type, each emitting the same normalized `(identifiers, observations, ports, vulns, context)` structure. Pure functions, no UI.
2. **Data model + reconciliation** (`core/`) — the schema above + the resolution engine. SQLite now; the DDL is written to be SQLite/SQL-Server portable (avoid SQLite-only quirks; UUIDs as TEXT).
3. **UI** (`ui/`) — CustomTkinter now, WPF/WinForms later. Talks only to `core/` via a defined service interface, so swapping it out doesn't touch the model.

Keeping parsers and reconciliation UI-free means the port is "reimplement the same interfaces in C#," not "reverse-engineer what the app does."

---

## 7. Device list view — UI specification (v1)

The primary screen. The data model above exists to feed this view; every capability here
must be a query against the schema, with no UI-side data munging.

### 8.1 Presentation

- **Default: grouped by subnet.** Devices grouped under CIDR headers (/24 by default,
  derived from best_primary_ip; group boundaries user-adjustable later), ordered by
  **numeric IP** within each group. IP and CIDR sorting is always numeric on address
  bytes — never string sort (10.10.20.9 sorts before 10.10.20.100).
- Grouping can be toggled off for a flat list.
- **Sortable columns (v1):** ip (numeric), hostname, mac, first_seen (both directions),
  last_seen (both directions), status, device_role, open-port count, network/enclave.
- **Search box:** single field, substring match across hostname / FQDN / IP / MAC.
- **Detail pane** (already in milestone 1): selected device's observations, identifiers,
  ports, scan history.

### 8.2 Freshness window (first-class concept, not just a filter)

The ConMon compliance lens. A toolbar control selects a window: **7 / 30 / 90 days or
custom**. Every device row is evaluated against it:

| State | Rule | Row treatment |
|---|---|---|
| `fresh` | last_seen within window | normal (subtle green accent) |
| `stale` | last_seen outside window | amber highlight |
| `missing` | absent from the most recent scan_run covering its subnet | red highlight |

- The window setting persists between sessions (user setting).
- One-click filter: "stale only" / "missing only".
- The freshness state must be computed in Core (a query/service, unit-testable), not in
  the view layer — the same computation later drives exports and reports.

### 8.3 Scan-over-scan delta (v1)

Pick two scan_runs — default "latest vs. previous for the same target_scope" — and show
three buckets:

- **New:** devices in B but not A.
- **Missing:** devices in A but not B.
- **Changed:** devices in both with differences worth flagging: new/removed open ports,
  OS change, IP change, hostname change.

Delta is computed from observations (scan_run membership), requires no new tables, and
lives in Core as a service with unit tests. UI: a "Compare scans" mode or panel reachable
from the main window.

### 8.4 Rogue / baseline integration (v1)

- `authorized_baseline` comparison surfaces as a **column** (authorized / rogue / unknown)
  and a one-click **"rogue only" filter**.
- The high-priority combination — **new since last scan AND not in baseline** — gets a
  distinct visual treatment (this is the "unauthorized device just appeared" alert).
- Baseline import: simple CSV/xlsx of authorized identifiers (hostname/MAC/serial) for
  v1; eMASS-sourced later.

### 8.5 Deferred (designed-for, not built in v1)

- Source coverage badges per row (which of nmap/ACAS/AD has seen the device) — schema
  already supports it via observation.source_type.
- Export-current-view to xlsx (evidence snapshot) — will reuse the eMASS export layer.
- Saved views (named filter/sort/window presets).
- Vuln posture columns (CAT I/II counts) — arrives with ACAS ingest.

---

## 8. Open questions before build

1. **eMASSter target** — REST API hardware baseline vs. bulk spreadsheet vs. both? (Section 3.9.)
2. **dScout salvage** — connect the dScout folder so I can lift its proven nmap parser and eMASS export rather than rewriting them.
3. **Enclave handling** — do you want one database per enclave (NIPR/SIPR are physically separate networks and can't share a DB), or one schema deployed independently per enclave with identical structure? I've assumed the latter, with `network` as a column for the DREN/COMPASS/MissionNet case where they might co-locate.
4. **Passive discovery scope** — continuous scapy sniffing (long-running listener) or on-demand ARP sweeps? Changes whether we need a background service.
5. **Software inventory** — out of scope for v0.1, but the model leaves room for an `installed_software` table hanging off `device` if you want STIG/software-list coverage later.
