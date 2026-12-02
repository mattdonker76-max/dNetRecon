# eMASS list templates

Put **blank** eMASS templates here, so the export can match their columns exactly:

- `emass-hardware-list-template.xlsx` (or `.csv`)
- `emass-software-list-template.xlsx` (or `.csv`)

**This repository is public.** Only commit templates that hold column headers and DISA's own
instructions. Never commit a list exported from a real system: system names, IP addresses, serial
numbers and owners can be CUI.

A filled-in example (real or sanitized) is useful for seeing how values are formatted. Put it in
`local-only/` at the repository root instead. That folder is ignored by git, so it never leaves
this PC.
