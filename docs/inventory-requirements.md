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
| 14 | In Latest Scan | computed: present in the most recent scan of its subnet |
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

No public copy of the column layout was found. Blank templates go in `docs/templates/emass/`
(see the README there), and the eMASS export will be mapped to them exactly.

## 6. Resulting dNetRecon device fields

| Group | Fields |
|---|---|
| Identity | Asset name, asset tag, serial #, property #, NetBIOS name |
| Hardware | Role / asset type, manufacturer, model, virtual, firmware version |
| Software | OS name & version, patch level, baseline configuration, authenticated scan |
| Network | VLAN / network ID, public-facing, connection point |
| Accountability | System / authorization boundary, system owner, application owner, function, diagram label |
| Location | Building, room, rack, location text |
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
