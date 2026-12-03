# Inventory requirements: what a full inventory capture must record

Research behind dNetRecon's device fields and exports, gathered 2026-12-02 from the primary
sources listed at the end. Use this file when deciding whether a field belongs in the inventory
and what to call it.

## 1. FedRAMP Integrated Inventory Workbook (SSP Appendix M)

The official template's inventory sheet has 25 columns. dNetRecon's FedRAMP export (milestone 2)
fills them in this order:

| # | Column | dNetRecon source |
|---|---|---|
| 1 | Unique Asset Identifier | Asset name, else FQDN, else IP (device_id kept internally) |
| 2 | IPv4 or IPv6 Address | best_primary_ip |
| 3 | Virtual | is_virtual (auto, editable) |
| 4 | Public | is_public_facing (editable) |
| 5 | DNS Name or URL | best_fqdn |
| 6 | NetBIOS Name | netbios identifier |
| 7 | MAC Address | best_mac |
| 8 | Authenticated Scan | editable yes/no |
| 9 | Baseline Configuration Name | editable (STIG / CIS benchmark name) |
| 10 | OS Name and Version | best_os (auto, editable) |
| 11 | Location | building / room / rack / location text |
| 12 | Asset Type | device_role (auto, editable) |
| 13 | Hardware Make/Model | manufacturer + model |
| 14 | In Latest Scan | computed: seen in the most recent scan that covered its address |
| 15 | Software/Database Vendor | deferred (software inventory) |
| 16 | Software/Database Name & Version | deferred (software inventory) |
| 17 | Patch Level | editable |
| 18 | Diagram Label | editable |
| 19 | Comments | notes |
| 20 | Serial #/Asset Tag# | serial / asset tag identifiers |
| 21 | VLAN/Network ID | editable |
| 22 | System Administrator/Owner | editable |
| 23 | Application Administrator/Owner | editable |
| 24 | Function | editable |
| 25 | End-of-Life | editable date |

FedRAMP guidance on column 1: for non-container assets the identifier is typically a hostname,
IP or URL that the scans can confirm, and identifiers must match across the inventory, POA&M and
scan results.

## 2. NIST SP 800-53 Rev 5, CM-8 System Component Inventory

Control text: develop and document an inventory that (1) accurately reflects the system,
(2) includes all components, (3) has no duplicate accounting and no components assigned to other
systems, (4) is at the granularity needed for tracking and reporting, and (5) includes
organization-defined accountability information. Review and update it at an organization-defined
frequency.

The control's guidance names that accountability information: **system name, software owners,
software version numbers, hardware inventory specifications, software license information, and
for networked components the machine names and network addresses across all protocols (IPv4,
IPv6)**. Hardware specifications include **date of receipt, cost, model, serial number,
manufacturer, supplier information, component type and physical location**. Preventing duplicate
accounting "necessitates use of a unique identifier for each component."

Enhancements and how dNetRecon meets them:

| Enhancement | Meaning | dNetRecon |
|---|---|---|
| CM-8(1) | Update on installation and removal | Rescans; new and missing highlighting (milestone 2) |
| CM-8(2) | Automated maintenance | Scans and imports reconcile automatically |
| CM-8(3) | Automated unauthorized-component detection | Approved-device list and rogue flag (milestone 2) |
| CM-8(4) | Accountability information (responsible individuals) | System owner / application owner fields |
| CM-8(5) | (withdrawn; folded into the base control) | Reconciliation engine prevents duplicates |
| CM-8(6) | Assessed configurations and approved deviations | Baseline configuration field |
| CM-8(7) | Centralized repository | The SQLite database; exports |
| CM-8(8) | Automated location tracking | Location fields; switch port from captures (later) |
| CM-8(9) | Assignment of components to systems | System / authorization boundary field |

## 3. NIST IR 8011 Vol. 2, Hardware Asset Management (HWAM)

HWAM compares an **actual state** (what is on the network) with a **desired state** (the
authorized hardware inventory). Devices found but not authorized are defects.

**Actual state (Table 3):** IP address, MAC address, host certificate or agent ID, device domain
name, device authentication (802.1X); OS identification (SWID tag or CPE: vendor, product,
version, release level, patch level); machine-readable hardware identifiers; location data such
as the edge switch that detected the device; **date/time first discovered and last seen**.

**Desired state (Table 4):** serial number or vendor asset tag; expected hardware CPE (vendor,
product, model number); static IP where applicable; MAC address; **property number**; expected OS
CPE; the **device manager** (a person or organization, not overloaded); expected connection point
(switch port, wireless access point) and physical location (building, room); the **period the
device is authorized**; and **status** (authorized, expired, pending approval, missing) with date
first authorized, date of most recent authorization and date authorization revoked.

Discovery methods it lists: passive listening, active IP range scanning, mining DHCP logs and
switch tables, and network access control. dNetRecon covers active scanning now and passive
listening with capture import (planned), with DHCP import later.

## 4. CISA BOD 23-01 (federal civilian agencies)

Automated asset discovery **every 7 days** covering at least the agency's full IPv4 space, and
vulnerability enumeration initiated every 14 days across all discovered assets. This is why the
freshness window offers 7 days.

## 5. eMASS hardware and software lists

Blank templates are in `docs/templates/emass/` (headers only; the sample rows they came with are
kept in the git-ignored `local-only/`). Each is one sheet holding an Excel table.

### Hardware list (sheet "HW Baseline", 21 columns)

| # | Column | dNetRecon source |
|---|---|---|
| 1 | # | device_id (a GUID, as the sample uses) |
| 2 | Component Type | Role / function (e.g. "DNS Server (Primary)") |
| 3 | Asset Name | Asset name, else hostname |
| 4 | Nickname | **new editable field**, else short hostname |
| 5 | MAC Address | best_mac |
| 6 | Asset IP Address | best_primary_ip |
| 7 | Public Facing | Yes / No (editable) |
| 8 | Public Facing FQDN | best_fqdn when public-facing |
| 9 | Public Facing IP Address | IP when public-facing |
| 10 | Public Facing URL(s) | **new editable field**; "N/A" when not public |
| 11 | Virtual Asset? | Yes / No (auto, editable) |
| 12 | Manufacturer | Manufacturer, else MAC vendor; "Virtual" for virtual assets (as the sample does) |
| 13 | Model Number | Model; "Virtual" for virtual assets |
| 14 | Serial Number | Serial identifier; "Virtual" for virtual assets |
| 15 | Line Item Number | **new editable field** |
| 16 | National Stock Number | **new editable field** |
| 17 | OS/iOS/FW Version | OS name & version, else firmware |
| 18 | Memory Size / Type | **new editable field** |
| 19 | Location (P/C/S & Building) | Post/camp/station + building, room, rack |
| 20 | Approval Status | Authorization status from the approved-device list (milestone 2) |
| 21 | Critical Information System Asset? | **new editable Yes / No field** |

### Software list (sheet "SW Baseline", 34 columns)

`#`, Software Type, Software Vendor, Software Name, Version, Parent System, Subsystem, Network,
Hosting Environment, Software Dependencies, Cryptographic Hash, In Service Data, IT Budget UII,
Fiscal Year (FY), POP End Date, License or Contract, License Term, Cost per License, Total
Licenses, Total License Cost, Licenses Used, License POC, License Renewal Date, License Expiration
Date, Approval Status, Approval Date, Release Date, Maintenance Date, Retirement Date, End of
Life/Support Date, Extended End of Life/Support Date, Critical Information System Asset?,
Location, Purpose.

Most of these are licensing and budget data that no scanner can see. Until software inventory
exists, the export writes one row per distinct operating system found (vendor, name and version
from nmap's OS/CPE match, Parent System and Network from the device's boundary and network) and
leaves the licensing columns blank for the owner to fill in.

## 6. Resulting dNetRecon device fields

| Group | Fields |
|---|---|
| Identity | Asset name, nickname, asset tag, serial #, property #, NetBIOS name |
| Hardware | Role / asset type, manufacturer, model, virtual, firmware version, memory size / type, critical asset (yes/no) |
| Procurement | Line item number, national stock number |
| Software | OS name & version, patch level, baseline configuration, authenticated scan |
| Network | VLAN / network ID, public-facing, public-facing URL(s), connection point |
| Accountability | System / authorization boundary, system owner, application owner, function, diagram label |
| Location | Post/camp/station, building, room, rack, location text |
| Lifecycle | End-of-life, date received, supplier, cost |
| Notes | Comments |
| Computed | IP, FQDN, MAC, first seen, last seen, in latest scan, authorization status |

Manual values are stored as `manual` observations (append-only, with who and when) and outrank
every scanner in the projection; asset tag and serial are also identifiers, so they strengthen
matching.

## Sources

- FedRAMP SSP Appendix M, Integrated Inventory Workbook template:
  https://www.fedramp.gov/resources/templates/SSP-Appendix-M-Integrated-Inventory-Workbook-Template.xlsx
- NIST SP 800-53 Rev 5 (official OSCAL catalog):
  https://github.com/usnistgov/oscal-content/tree/main/nist.gov/SP800-53/rev5
- NIST IR 8011 Vol. 2, Tables 3 and 4: https://nvlpubs.nist.gov/nistpubs/ir/2017/NIST.IR.8011-2.pdf
- CISA BOD 23-01:
  https://www.cisa.gov/news-events/directives/bod-23-01-improving-asset-visibility-and-vulnerability-detection-federal-networks
