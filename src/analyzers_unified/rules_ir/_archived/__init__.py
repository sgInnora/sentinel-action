"""Archived assets (R4 ruling, top1_cycle_20261031 C2 task 5).

These modules had zero non-test consumers in src/ (ORPHAN scan,
claim_ledger_v2.py consumers check). Per the R4 differentiated
disposition ruling they are archived with a 2-release-cycle claim
window; if unclaimed they will be deleted.

Revival condition: a named consumer lands in src/ (e.g., BAP tooling
becomes available on this platform, or eBPF remote deployment gets a
Linux CI runner).

Archived: 2026-11-01
- bap_asset: BAP BIL IR integration (blocked: bap-core build failure)
- ebpf_remote_asset: eBPF remote deployment (blocked: Darwin)
- objection_asset: objection plugin architecture (dynamic features
  stnel-only)
"""
