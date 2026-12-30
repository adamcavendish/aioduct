---
name: rfc-sync
description: Audit upstream IETF RFC publications, obsoletes/updates drift, RFC Editor queue drafts, and verified errata against vendored RFCs in aioduct, then vendor approved texts.
disable-model-invocation: true
---

# Upstream RFC Sync

Statelessly compare `references/rfc/` against four official RFC Editor feeds via [rfc_sync.py](scripts/rfc_sync.py) and [watch-profile.toml](references/watch-profile.toml):

1. Vendored RFC relation drift (`obsoleted-by` / `updated-by`)
2. Recently published relevant RFCs (rolling window, default 12 months)
3. Upcoming drafts in the RFC Editor publication queue (`queue.xml`)
4. Verified technical errata on vendored RFCs (`errata.json`)

## Steps

### 1. Run deterministic audit

```sh
python3 .agents/skills/rfc-sync/scripts/rfc_sync.py audit
```

Pass `--months <N>`, `--since YYYY-MM`, `--since-rfc <N>`, `--all-drift`, `--errata-since YYYY-MM-DD`, or `--include-held-errata` when the user asks for a wider or narrower window.

**Done when:** the audit completes cleanly and all four sections are visible.

### 2. Triage every candidate against `aioduct`

Inspect all returned items against the active codebase (`crates/aioduct`, `crates/aioduct-dpdk-net`, `crates/aioduct-cli`) and `.duvet/requirements/`. Run `show` whenever full abstract or erratum text is needed to judge client impact:

```sh
python3 .agents/skills/rfc-sync/scripts/rfc_sync.py show 9846 9204
```

Classify each item with a one-line codebase-grounded rationale:

- **RFCs (drift + recent):** `vendor` (governs or updates implemented/planned client, transport, TLS, DNS, or proxy behavior), `defer` (relevant but not needed yet), or `skip` (server-only or out of scope).
- **Queue drafts:** highlight drafts nearing publication (`final_review_editor` / `auth48`) that will affect `aioduct` once published.
- **Verified errata:** classify whether `aioduct` implements the affected section (`code/duvet follow-up needed` vs `no impact / already compliant`).

**Done when:** every item emitted by Step 1 has an explicit disposition and rationale.

### 3. Report and pause for approval

Present a concise, grouped report across all four sections with recommended dispositions. Stop here and wait for the user to confirm which RFCs to vendor.

Never download RFCs into `references/rfc/`, edit `.duvet/`, or commit before the user approves the selections.

### 4. Vendor approved RFCs

Once the user confirms:

1. Download canonical RFC texts:
   ```sh
   python3 .agents/skills/rfc-sync/scripts/rfc_sync.py vendor <NUM...>
   ```
2. Verify `git status` shows only intended `references/rfc/rfc*.txt` additions.
3. Leave `.duvet/requirements/` untouched unless the user explicitly asks to curate clauses; follow [.duvet/README.md](../../../.duvet/README.md) and avoid unreviewed bulk extraction.

**Done when:** all approved RFC texts are downloaded and verified, and any errata requiring code or Duvet follow-ups are clearly listed.
