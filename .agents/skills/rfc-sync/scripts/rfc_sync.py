#!/usr/bin/env python3
"""Stateless upstream RFC sync tool for aioduct.

Checks four official RFC Editor sources against vendored texts in references/rfc/:
1. Vendored RFC relation drift (obsoleted-by / updated-by in rfc-index.xml)
2. Recently published relevant RFCs (rfc-index.xml)
3. Upcoming drafts in the RFC Editor publication queue (queue.xml)
4. Verified technical errata on vendored RFCs (errata.json)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import sys
import tempfile
import tomllib
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any

RFC_INDEX_URL = "https://www.rfc-editor.org/rfc-index.xml"
RFC_QUEUE_URL = "https://queue.rfc-editor.org/api/v1/queue.xml"
RFC_ERRATA_URL = "https://www.rfc-editor.org/api/v1/errata.json"
RFC_TXT_URL_TMPL = "https://www.rfc-editor.org/rfc/rfc{num}.txt"
USER_AGENT = "aioduct-rfc-sync/1.0 (+https://github.com/adamcavendish/aioduct)"
HTTP_TIMEOUT_SECS = 45

RFC_INDEX_NS = {"r": "https://www.rfc-editor.org/rfc-index"}

MONTH_MAP = {
    "January": 1,
    "February": 2,
    "March": 3,
    "April": 4,
    "May": 5,
    "June": 6,
    "July": 7,
    "August": 8,
    "September": 9,
    "October": 10,
    "November": 11,
    "December": 12,
}


@dataclass
class RfcEntry:
    num: int
    title: str
    pub_date: str
    pub_year: int
    pub_month: int
    wg: str
    area: str
    stream: str
    status: str
    draft: str
    abstract: str
    obsoletes: list[int] = field(default_factory=list)
    obsoleted_by: list[int] = field(default_factory=list)
    updates: list[int] = field(default_factory=list)
    updated_by: list[int] = field(default_factory=list)


@dataclass
class QueueEntry:
    draft_id: str
    draft_file: str
    date_received: str
    assignments: list[str]
    blocking_refs: list[str]
    authors: str
    title: str
    source: str
    wg_guess: str


def parse_rfc_num(doc_id: str) -> int | None:
    m = re.fullmatch(r"\s*(?:RFC)?0*(\d+)\s*", doc_id, flags=re.IGNORECASE)
    return int(m.group(1)) if m else None


def strip_draft_rev(draft: str) -> str:
    s = draft.strip()
    s = re.sub(r"\.txt$", "", s, flags=re.IGNORECASE)
    s = re.sub(r"-\d{2}$", "", s)
    return s


def extract_wg_from_draft(draft_id: str) -> str:
    m = re.match(r"^draft-(?:ietf|irtf)-([a-z0-9]+)-", draft_id.lower())
    return m.group(1) if m else ""


def subtract_months(today: dt.date, months: int) -> dt.date:
    total = today.year * 12 + (today.month - 1) - months
    year, month_zero = divmod(total, 12)
    month = month_zero + 1
    day = min(today.day, 28)
    return dt.date(year, month, day)


def default_profile_path() -> pathlib.Path:
    return pathlib.Path(__file__).resolve().parent.parent / "references" / "watch-profile.toml"


def find_repo_root(explicit: str | None) -> pathlib.Path:
    if explicit:
        p = pathlib.Path(explicit).expanduser().resolve()
        if not (p / "references" / "rfc").is_dir():
            raise SystemExit(f"error: {p} does not contain references/rfc/")
        return p

    candidates = [pathlib.Path.cwd().resolve(), pathlib.Path(__file__).resolve().parent]
    for start in candidates:
        for cur in (start, *start.parents):
            if (cur / "references" / "rfc").is_dir():
                return cur
    raise SystemExit("error: could not locate repository root containing references/rfc/; pass --repo")


def default_cache_dir() -> pathlib.Path:
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg:
        return pathlib.Path(xdg).expanduser() / "aioduct-rfc-sync"
    if sys.platform == "darwin":
        return pathlib.Path.home() / "Library" / "Caches" / "aioduct-rfc-sync"
    return pathlib.Path.home() / ".cache" / "aioduct-rfc-sync"


def load_profile(path: pathlib.Path) -> dict[str, Any]:
    with path.open("rb") as f:
        return tomllib.load(f)


def atomic_write_bytes(path: pathlib.Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def fetch_feed(
    name: str,
    url: str,
    cache_dir: pathlib.Path | None,
    *,
    offline: bool = False,
    refresh: bool = False,
) -> bytes:
    if cache_dir is None:
        if offline:
            raise SystemExit("error: --offline cannot be combined with --no-cache")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
                return resp.read()
        except urllib.error.HTTPError as err:
            raise SystemExit(f"error: failed to fetch {url}: HTTP {err.code} {err.reason}") from err
        except urllib.error.URLError as err:
            raise SystemExit(f"error: failed to fetch {url}: {err.reason}") from err

    cache_dir.mkdir(parents=True, exist_ok=True)
    data_path = cache_dir / f"{name}.data"
    meta_path = cache_dir / f"{name}.meta.json"

    meta: dict[str, Any] = {}
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            meta = {}

    if offline:
        if not data_path.is_file():
            raise SystemExit(
                f"error: offline mode requested but cache missing for {name} ({data_path})"
            )
        return data_path.read_bytes()

    headers = {"User-Agent": USER_AGENT}
    if not refresh and data_path.is_file():
        if meta.get("etag"):
            headers["If-None-Match"] = meta["etag"]
        elif meta.get("last_modified"):
            headers["If-Modified-Since"] = meta["last_modified"]

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
            body = resp.read()
            new_meta = {
                "url": url,
                "etag": resp.headers.get("ETag"),
                "last_modified": resp.headers.get("Last-Modified"),
                "fetched_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            atomic_write_bytes(data_path, body)
            atomic_write_bytes(meta_path, json.dumps(new_meta, indent=2).encode("utf-8"))
            return body
    except urllib.error.HTTPError as err:
        if err.code == 304 and data_path.is_file():
            return data_path.read_bytes()
        raise SystemExit(f"error: failed to fetch {url}: HTTP {err.code} {err.reason}") from err
    except urllib.error.URLError as err:
        raise SystemExit(f"error: failed to fetch {url}: {err.reason}") from err


def list_vendored_rfcs(repo_root: pathlib.Path) -> set[int]:
    rfc_dir = repo_root / "references" / "rfc"
    out: set[int] = set()
    for p in rfc_dir.glob("rfc*.txt"):
        m = re.fullmatch(r"rfc(\d+)\.txt", p.name)
        if m:
            out.add(int(m.group(1)))
    return out


def parse_rfc_index(xml_bytes: bytes) -> dict[int, RfcEntry]:
    root = ET.fromstring(xml_bytes)
    entries: dict[int, RfcEntry] = {}

    def doc_id_list(parent: ET.Element, tag: str) -> list[int]:
        node = parent.find(f"r:{tag}", RFC_INDEX_NS)
        if node is None:
            return []
        nums: list[int] = []
        for child in node.findall("r:doc-id", RFC_INDEX_NS):
            if child.text:
                n = parse_rfc_num(child.text)
                if n is not None:
                    nums.append(n)
        return nums

    for elem in root.findall("r:rfc-entry", RFC_INDEX_NS):
        doc_id = elem.findtext("r:doc-id", default="", namespaces=RFC_INDEX_NS)
        num = parse_rfc_num(doc_id)
        if num is None:
            continue
        title = " ".join((elem.findtext("r:title", default="", namespaces=RFC_INDEX_NS)).split())
        date_el = elem.find("r:date", RFC_INDEX_NS)
        month_str = date_el.findtext("r:month", default="", namespaces=RFC_INDEX_NS) if date_el is not None else ""
        year_str = date_el.findtext("r:year", default="0", namespaces=RFC_INDEX_NS) if date_el is not None else "0"
        pub_year = int(year_str) if year_str.isdigit() else 0
        pub_month = MONTH_MAP.get(month_str, 0)
        pub_date = f"{pub_year:04d}-{pub_month:02d}" if pub_year and pub_month else (str(pub_year) if pub_year else "unknown")

        wg = (elem.findtext("r:wg_acronym", default="", namespaces=RFC_INDEX_NS) or "").strip()
        area = (elem.findtext("r:area", default="", namespaces=RFC_INDEX_NS) or "").strip()
        stream = (elem.findtext("r:stream", default="", namespaces=RFC_INDEX_NS) or "").strip()
        status = (elem.findtext("r:current-status", default="", namespaces=RFC_INDEX_NS) or "").strip()
        draft = (elem.findtext("r:draft", default="", namespaces=RFC_INDEX_NS) or "").strip()

        abstract_el = elem.find("r:abstract", RFC_INDEX_NS)
        abstract_parts: list[str] = []
        if abstract_el is not None:
            for p_el in abstract_el.findall("r:p", RFC_INDEX_NS):
                txt = " ".join("".join(p_el.itertext()).split())
                if txt:
                    abstract_parts.append(txt)
        abstract = " ".join(abstract_parts)

        entries[num] = RfcEntry(
            num=num,
            title=title,
            pub_date=pub_date,
            pub_year=pub_year,
            pub_month=pub_month,
            wg=wg,
            area=area,
            stream=stream,
            status=status,
            draft=draft,
            abstract=abstract,
            obsoletes=doc_id_list(elem, "obsoletes"),
            obsoleted_by=doc_id_list(elem, "obsoleted-by"),
            updates=doc_id_list(elem, "updates"),
            updated_by=doc_id_list(elem, "updated-by"),
        )
    return entries


def parse_queue(xml_bytes: bytes) -> list[QueueEntry]:
    root = ET.fromstring(xml_bytes)
    entries: list[QueueEntry] = []
    for sec in root:
        if not sec.tag.endswith("section"):
            continue
        for ent in sec:
            if not ent.tag.endswith("entry"):
                continue
            draft_id = (ent.attrib.get("id") or "").strip()
            draft_file = ""
            date_received = ""
            assignments: list[str] = []
            blocking_refs: list[str] = []
            authors = ""
            title = ""
            source = ""
            for child in ent:
                tag = child.tag.split("}")[-1]
                text = " ".join((child.text or "").split())
                if tag == "draft":
                    draft_file = text
                elif tag == "date-received":
                    date_received = text
                elif tag == "assignments":
                    for a in child:
                        atxt = " ".join((a.text or "").split())
                        if atxt:
                            assignments.append(atxt)
                elif tag == "normRef":
                    rname = ""
                    rstate = ""
                    for rc in child:
                        rtag = rc.tag.split("}")[-1]
                        if rtag == "ref-name":
                            rname = (rc.text or "").strip()
                        elif rtag == "ref-state":
                            rstate = (rc.text or "").strip()
                    if rname:
                        blocking_refs.append(f"{rname} ({rstate})" if rstate else rname)
                elif tag == "authors":
                    authors = text
                elif tag == "title":
                    title = text
                elif tag == "source":
                    source = text

            if not draft_id and draft_file:
                draft_id = strip_draft_rev(draft_file)
            entries.append(
                QueueEntry(
                    draft_id=draft_id,
                    draft_file=draft_file,
                    date_received=date_received,
                    assignments=assignments,
                    blocking_refs=blocking_refs,
                    authors=authors,
                    title=title,
                    source=source,
                    wg_guess=extract_wg_from_draft(draft_id),
                )
            )
    return entries


def parse_errata(json_bytes: bytes) -> list[dict[str, Any]]:
    data = json.loads(json_bytes.decode("utf-8"))
    if not isinstance(data, list):
        raise SystemExit("error: unexpected errata.json format (expected JSON array)")
    return data


def compile_keywords(patterns: list[str]) -> list[tuple[str, re.Pattern[str]]]:
    return [(pat, re.compile(pat, flags=re.IGNORECASE)) for pat in patterns]


def match_rfc_profile(
    entry: RfcEntry,
    watched_wgs: set[str],
    exclude_wgs: set[str],
    kw_regexes: list[tuple[str, re.Pattern[str]]],
) -> list[str]:
    reasons: list[str] = []
    wg_lower = entry.wg.lower()
    if wg_lower and wg_lower in watched_wgs:
        reasons.append(f"wg:{wg_lower}")
    if wg_lower not in exclude_wgs:
        for pat, rx in kw_regexes:
            if rx.search(entry.title):
                reasons.append(f"kw:{pat}")
                break
    return reasons


def match_queue_profile(
    entry: QueueEntry,
    watched_wgs: set[str],
    watched_sources: set[str],
    exclude_wgs: set[str],
    kw_regexes: list[tuple[str, re.Pattern[str]]],
) -> list[str]:
    reasons: list[str] = []
    if entry.wg_guess and entry.wg_guess in watched_wgs:
        reasons.append(f"wg:{entry.wg_guess}")
    elif entry.source.lower() in watched_sources:
        reasons.append(f"source:{entry.source}")

    if not reasons and entry.wg_guess not in exclude_wgs:
        for pat, rx in kw_regexes:
            if rx.search(entry.title):
                reasons.append(f"kw:{pat}")
                break
    return reasons


def truncate(text: str, max_len: int) -> str:
    clean = " ".join(text.split())
    if len(clean) <= max_len:
        return clean
    return clean[: max_len - 1].rstrip() + "…"


def resolve_cache_dir(args: argparse.Namespace) -> pathlib.Path | None:
    if args.no_cache:
        return None
    return pathlib.Path(args.cache_dir).expanduser().resolve() if args.cache_dir else default_cache_dir()


def cmd_audit(args: argparse.Namespace) -> int:
    repo_root = find_repo_root(args.repo)
    profile_path = pathlib.Path(args.profile).expanduser().resolve() if args.profile else default_profile_path()
    cache_dir = resolve_cache_dir(args)

    profile = load_profile(profile_path)
    vendored = list_vendored_rfcs(repo_root)

    watched_wgs = {w.lower() for w in profile.get("watched_wgs", [])}
    watched_sources = {s.lower() for s in profile.get("watched_queue_sources", [])}
    exclude_wgs = {w.lower() for w in profile.get("keyword_exclude_wgs", [])}
    ignore_drift_rfcs = {str(k): str(v) for k, v in profile.get("ignore_drift_rfcs", {}).items()}
    kw_regexes = compile_keywords(profile.get("title_keywords", []))

    months = args.months if args.months is not None else int(profile.get("default_months", 12))
    if months < 1:
        raise SystemExit("error: --months must be >= 1")
    cutoff_date = subtract_months(dt.datetime.now(dt.timezone.utc).date(), months)

    since_rfc: int | None = args.since_rfc
    since_month: str | None = None
    if since_rfc is None:
        if args.since is not None:
            if not re.fullmatch(r"\d{4}-\d{2}", args.since):
                raise SystemExit("error: --since must be YYYY-MM")
            since_month = args.since
        else:
            since_month = cutoff_date.strftime("%Y-%m")

    drift_since_year = (
        0
        if args.all_drift
        else (
            args.drift_since_year
            if args.drift_since_year is not None
            else int(profile.get("default_drift_since_year", 2022))
        )
    )

    if args.errata_since is not None:
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.errata_since):
            raise SystemExit("error: --errata-since must be YYYY-MM-DD")
        errata_since = args.errata_since
    else:
        errata_since = cutoff_date.strftime("%Y-%m-%d")

    index_bytes = fetch_feed("rfc-index", RFC_INDEX_URL, cache_dir, offline=args.offline, refresh=args.refresh)
    index = parse_rfc_index(index_bytes)
    latest_rfc = max(index) if index else 0

    # 1. Relation drift (obsoleted-by / updated-by) on ALL vendored RFCs.
    drift_map: dict[int, dict[str, Any]] = {}
    for vnum in sorted(vendored):
        ventry = index.get(vnum)
        if not ventry:
            continue
        for rel_kind, targets in (("OBSOLETES", ventry.obsoleted_by), ("UPDATES", ventry.updated_by)):
            for target in targets:
                if target in vendored:
                    continue
                if not args.include_excluded and str(target) in ignore_drift_rfcs:
                    continue
                tentry = index.get(target)
                bucket = drift_map.setdefault(
                    target,
                    {
                        "rfc": target,
                        "title": tentry.title if tentry else "(unknown in index)",
                        "pub_date": tentry.pub_date if tentry else "unknown",
                        "pub_year": tentry.pub_year if tentry else 0,
                        "wg": tentry.wg if tentry else "",
                        "status": tentry.status if tentry else "",
                        "abstract": tentry.abstract if tentry else "",
                        "excluded": ignore_drift_rfcs.get(str(target)),
                        "relations": [],
                    },
                )
                bucket["relations"].append({"kind": rel_kind, "vendored_rfc": vnum})

    all_relation_drift = sorted(
        drift_map.values(),
        key=lambda item: (
            0 if any(r["kind"] == "OBSOLETES" for r in item["relations"]) else 1,
            -item["rfc"],
        ),
    )
    relation_drift = []
    older_updates_omitted = 0
    for item in all_relation_drift:
        has_obsoletes = any(r["kind"] == "OBSOLETES" for r in item["relations"])
        if has_obsoletes or item["pub_year"] >= drift_since_year:
            relation_drift.append(item)
        else:
            older_updates_omitted += 1

    # 2. Recently published candidate RFCs within window.
    drift_nums = {item["rfc"] for item in relation_drift}
    new_candidates: list[dict[str, Any]] = []
    for num in sorted(index.keys(), reverse=True):
        entry = index[num]
        if since_rfc is not None:
            if num <= since_rfc:
                break
        else:
            assert since_month is not None
            if entry.pub_year == 0 or entry.pub_date < since_month:
                continue
        if num in vendored:
            continue
        matches = match_rfc_profile(entry, watched_wgs, exclude_wgs, kw_regexes)
        if not matches:
            continue
        new_candidates.append(
            {
                "rfc": num,
                "title": entry.title,
                "pub_date": entry.pub_date,
                "wg": entry.wg,
                "status": entry.status,
                "draft": entry.draft,
                "matches": matches,
                "in_relation_drift": num in drift_nums,
                "obsoletes": entry.obsoletes,
                "updates": entry.updates,
                "abstract": entry.abstract,
            }
        )

    # 3. RFC Editor publication queue.
    queue_candidates: list[dict[str, Any]] = []
    if not args.skip_queue:
        queue_bytes = fetch_feed("rfc-queue", RFC_QUEUE_URL, cache_dir, offline=args.offline, refresh=args.refresh)
        for q in parse_queue(queue_bytes):
            matches = match_queue_profile(q, watched_wgs, watched_sources, exclude_wgs, kw_regexes)
            if not matches:
                continue
            queue_candidates.append(
                {
                    "draft": q.draft_id,
                    "draft_file": q.draft_file,
                    "date_received": q.date_received,
                    "assignments": q.assignments,
                    "blocking_refs": q.blocking_refs,
                    "source": q.source,
                    "wg": q.wg_guess,
                    "title": q.title,
                    "matches": matches,
                }
            )
        queue_candidates.sort(key=lambda x: x["date_received"], reverse=True)

    # 4. Verified technical errata on vendored RFCs.
    errata_items: list[dict[str, Any]] = []
    if not args.skip_errata:
        errata_bytes = fetch_feed("rfc-errata", RFC_ERRATA_URL, cache_dir, offline=args.offline, refresh=args.refresh)
        allowed_statuses = {"Verified"}
        if args.include_held_errata:
            allowed_statuses.add("Held for Document Update")
        allowed_types = {"Technical"}
        if args.include_editorial_errata:
            allowed_types.add("Editorial")

        for e in parse_errata(errata_bytes):
            num = parse_rfc_num(str(e.get("doc-id", "")))
            if num is None or num not in vendored:
                continue
            status = str(e.get("errata_status_code", ""))
            etype = str(e.get("errata_type_code", ""))
            if status not in allowed_statuses or etype not in allowed_types:
                continue
            upd = str(e.get("update_date") or e.get("submit_date") or "")
            if errata_since and upd and upd[:10] < errata_since:
                continue
            errata_items.append(
                {
                    "errata_id": str(e.get("errata_id", "")),
                    "rfc": num,
                    "rfc_title": index[num].title if num in index else "",
                    "status": status,
                    "type": etype,
                    "section": str(e.get("section") or ""),
                    "submit_date": str(e.get("submit_date") or ""),
                    "update_date": upd,
                    "orig_text": str(e.get("orig_text") or ""),
                    "correct_text": str(e.get("correct_text") or ""),
                    "notes": str(e.get("notes") or ""),
                }
            )
        errata_items.sort(
            key=lambda x: (x["update_date"], int(x["errata_id"]) if x["errata_id"].isdigit() else 0),
            reverse=True,
        )

    result = {
        "meta": {
            "repo": str(repo_root),
            "profile": str(profile_path),
            "vendored_count": len(vendored),
            "vendored_max_rfc": max(vendored) if vendored else 0,
            "latest_upstream_rfc": latest_rfc,
            "new_rfc_bound": f"> RFC{since_rfc}" if since_rfc is not None else f">= {since_month}",
            "drift_since_year": drift_since_year,
            "older_updates_drift_omitted": older_updates_omitted,
            "errata_since": errata_since,
        },
        "relation_drift": relation_drift,
        "new_candidates": new_candidates,
        "queue_candidates": queue_candidates,
        "errata": errata_items,
    }

    if args.format == "json":
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print_markdown_audit(result)
    return 0


def print_markdown_audit(result: dict[str, Any]) -> None:
    m = result["meta"]
    print("# Upstream RFC Sync Audit")
    print()
    print(f"- Repo: `{m['repo']}`")
    print(f"- Vendored RFCs: **{m['vendored_count']}** (highest vendored: `RFC{m['vendored_max_rfc']}`)")
    print(
        f"- Upstream latest RFC: `RFC{m['latest_upstream_rfc']}` | New-RFC window: `{m['new_rfc_bound']}` | Errata window: `>= {m['errata_since']}`"
    )
    print()

    drift = result["relation_drift"]
    print(f"## 1. Vendored RFC Relation Drift ({len(drift)})")
    print()
    if not drift:
        print("_No unvendored `obsoleted-by` or recent `updated-by` RFCs found._")
    else:
        for item in drift:
            rels = ", ".join(f"{r['kind']} RFC {r['vendored_rfc']}" for r in item["relations"])
            excl = f" [EXCLUDED: {item['excluded']}]" if item.get("excluded") else ""
            wg_str = f", wg:{item['wg']}" if item["wg"] else ""
            print(f"- **`RFC {item['rfc']}`** ({item['pub_date']}{wg_str}, {item['status']}) — **{rels}**{excl}")
            print(f"  - Title: {item['title']}")
            if item["abstract"]:
                print(f"  - Abstract: {truncate(item['abstract'], 260)}")
    if m.get("older_updates_drift_omitted"):
        print(
            f"\n_({m['older_updates_drift_omitted']} older pre-{m['drift_since_year']} `UPDATES` RFCs omitted; pass `--all-drift` to inspect them.)_"
        )
    print()

    new_cands = result["new_candidates"]
    print(f"## 2. Recent Candidate RFCs (`{m['new_rfc_bound']}`) ({len(new_cands)})")
    print()
    if not new_cands:
        print("_No matching new RFCs found._")
    else:
        for item in new_cands:
            tag_str = " [also in drift]" if item["in_relation_drift"] else ""
            match_str = ", ".join(item["matches"])
            wg_str = f"wg:{item['wg']}" if item["wg"] else "no-wg"
            rel_bits = []
            if item["obsoletes"]:
                rel_bits.append("obsoletes " + ",".join(f"RFC{n}" for n in item["obsoletes"]))
            if item["updates"]:
                rel_bits.append("updates " + ",".join(f"RFC{n}" for n in item["updates"]))
            rel_str = f" ({'; '.join(rel_bits)})" if rel_bits else ""
            print(
                f"- **`RFC {item['rfc']}`** ({item['pub_date']}, {wg_str}, {item['status']}, match: `{match_str}`){tag_str}: {item['title']}{rel_str}"
            )
            if item["abstract"]:
                print(f"  - Abstract: {truncate(item['abstract'], 220)}")
    print()

    queue_cands = result["queue_candidates"]
    print(f"## 3. RFC Editor Queue — Upcoming Drafts ({len(queue_cands)})")
    print()
    if not queue_cands:
        print("_No matching drafts in RFC Editor queue._")
    else:
        for q in queue_cands:
            stage = ", ".join(q["assignments"]) if q["assignments"] else "unassigned"
            blocks = f", normRefs: {len(q['blocking_refs'])}" if q["blocking_refs"] else ""
            match_str = ", ".join(q["matches"])
            print(f"- **`{q['draft']}`** (received {q['date_received']}, stage: `{stage}`{blocks}, match: `{match_str}`)")
            print(f"  - Title: {q['title']} *(Source: {q['source']})*")
    print()

    errata = result["errata"]
    print(f"## 4. Verified Technical Errata on Vendored RFCs (`>= {m['errata_since']}`) ({len(errata)})")
    print()
    if not errata:
        print("_No matching errata found._")
    else:
        for e in errata:
            print(
                f"- **`RFC {e['rfc']}` Erratum #{e['errata_id']}** ({e['status']} / {e['type']}, updated {e['update_date'][:10]}, section `{e['section']}`) — {e['rfc_title']}"
            )
            if e["notes"]:
                print(f"  - Notes: {truncate(e['notes'], 220)}")
            elif e["correct_text"]:
                print(f"  - Corrected: {truncate(e['correct_text'], 220)}")


def cmd_show(args: argparse.Namespace) -> int:
    repo_root = find_repo_root(args.repo)
    cache_dir = resolve_cache_dir(args)
    vendored = list_vendored_rfcs(repo_root)

    index = parse_rfc_index(
        fetch_feed("rfc-index", RFC_INDEX_URL, cache_dir, offline=args.offline, refresh=args.refresh)
    )
    errata_raw = parse_errata(
        fetch_feed("rfc-errata", RFC_ERRATA_URL, cache_dir, offline=args.offline, refresh=args.refresh)
    )

    for raw_num in args.rfcs:
        num = parse_rfc_num(raw_num)
        if num is None:
            print(f"Invalid RFC identifier: {raw_num}", file=sys.stderr)
            return 2
        entry = index.get(num)
        if not entry:
            print(f"RFC {num}: not found in rfc-index.xml")
            continue
        print(f"# RFC {num}: {entry.title}")
        print(
            f"- Published: {entry.pub_date} | Status: {entry.status} | Stream: {entry.stream} | WG: {entry.wg or 'none'} | Area: {entry.area or 'none'}"
        )
        print(f"- Draft: {entry.draft or 'none'} | Vendored locally: {'yes' if num in vendored else 'no'}")
        if entry.obsoletes:
            print(f"- Obsoletes: {', '.join(f'RFC {n}' for n in entry.obsoletes)}")
        if entry.obsoleted_by:
            print(f"- Obsoleted by: {', '.join(f'RFC {n}' for n in entry.obsoleted_by)}")
        if entry.updates:
            print(f"- Updates: {', '.join(f'RFC {n}' for n in entry.updates)}")
        if entry.updated_by:
            print(f"- Updated by: {', '.join(f'RFC {n}' for n in entry.updated_by)}")
        print(f"- Abstract:\n  {entry.abstract or '(none)'}")

        matching_errata = [
            e
            for e in errata_raw
            if parse_rfc_num(str(e.get("doc-id", ""))) == num
            and e.get("errata_status_code") in ("Verified", "Held for Document Update")
            and (args.all_errata or e.get("errata_type_code") == "Technical")
        ]
        if matching_errata:
            print(f"\n## Errata ({len(matching_errata)})")
            for e in sorted(matching_errata, key=lambda x: str(x.get("update_date") or ""), reverse=True):
                print(
                    f"\n### Erratum #{e['errata_id']} ({e.get('errata_status_code')} / {e.get('errata_type_code')}, section `{e.get('section')}`, updated {e.get('update_date')})"
                )
                if e.get("orig_text"):
                    print(f"Original:\n```\n{e['orig_text'].strip()}\n```")
                if e.get("correct_text"):
                    print(f"Corrected:\n```\n{e['correct_text'].strip()}\n```")
                if e.get("notes"):
                    print(f"Notes: {e['notes'].strip()}")
        print()
    return 0


def cmd_vendor(args: argparse.Namespace) -> int:
    repo_root = find_repo_root(args.repo)
    rfc_dir = repo_root / "references" / "rfc"

    nums: list[int] = []
    for raw in args.rfcs:
        n = parse_rfc_num(raw)
        if n is None:
            raise SystemExit(f"error: invalid RFC identifier: {raw}")
        nums.append(n)

    for num in nums:
        dest = rfc_dir / f"rfc{num}.txt"
        if dest.exists() and not args.force:
            print(f"skip: {dest} already exists (pass --force to overwrite)")
            continue
        url = RFC_TXT_URL_TMPL.format(num=num)
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECS) as resp:
                data = resp.read()
        except urllib.error.HTTPError as err:
            raise SystemExit(f"error: failed to download {url}: HTTP {err.code} {err.reason}") from err
        except urllib.error.URLError as err:
            raise SystemExit(f"error: failed to download {url}: {err.reason}") from err

        if len(data) < 200:
            raise SystemExit(f"error: downloaded text for RFC {num} looks unexpectedly small ({len(data)} bytes)")
        head = data[:2048].decode("utf-8", errors="replace")
        if "<html" in head.lower() or "<!doctype html" in head.lower():
            raise SystemExit(f"error: {url} returned HTML instead of canonical RFC text")
        if f"Request for Comments: {num}" not in head and f"RFC {num}" not in head and f"RFC{num}" not in head:
            print(f"warning: RFC {num} header text did not match standard pattern; check {dest}", file=sys.stderr)

        atomic_write_bytes(dest, data)
        print(f"vendored: {dest} ({len(data)} bytes)")

    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Stateless upstream IETF RFC sync for aioduct references/rfc/.")
    sub = p.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--repo", help="Path to aioduct repository root (auto-detected by default).")
    common.add_argument("--cache-dir", help="HTTP ETag cache directory.")
    common.add_argument("--no-cache", action="store_true", help="Disable HTTP disk cache completely.")
    common.add_argument("--offline", action="store_true", help="Use cached feeds without network requests.")
    common.add_argument("--refresh", action="store_true", help="Bypass ETag cache and re-download upstream feeds.")

    p_audit = sub.add_parser("audit", parents=[common], help="Audit upstream RFC updates, queue drafts, and errata.")
    p_audit.add_argument("--profile", help="Path to watch-profile.toml.")
    p_audit.add_argument("--months", type=int, help="Rolling lookback window in months for new RFCs and errata.")
    p_audit.add_argument("--since", help="Explicit YYYY-MM start month for new-RFC discovery.")
    p_audit.add_argument("--since-rfc", type=int, help="Explicit RFC number lower bound (> N) for new-RFC discovery.")
    p_audit.add_argument(
        "--drift-since-year",
        type=int,
        help="Only list UPDATES drift published from this year onward (OBSOLETES always shown).",
    )
    p_audit.add_argument("--all-drift", action="store_true", help="Include all historical UPDATES drift regardless of year.")
    p_audit.add_argument("--errata-since", help="Explicit YYYY-MM-DD cutoff for errata update_date.")
    p_audit.add_argument("--include-excluded", action="store_true", help="Include profile ignore_drift_rfcs entries.")
    p_audit.add_argument("--include-editorial-errata", action="store_true", help="Include Editorial errata.")
    p_audit.add_argument("--include-held-errata", action="store_true", help="Include Held for Document Update errata.")
    p_audit.add_argument("--skip-queue", action="store_true", help="Skip RFC Editor queue check.")
    p_audit.add_argument("--skip-errata", action="store_true", help="Skip errata check.")
    p_audit.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_audit.set_defaults(func=cmd_audit)

    p_show = sub.add_parser("show", parents=[common], help="Show full metadata and errata for specific RFCs.")
    p_show.add_argument("rfcs", nargs="+", help="RFC number(s), e.g. 9849 or RFC9849.")
    p_show.add_argument("--all-errata", action="store_true", help="Include editorial errata in output.")
    p_show.set_defaults(func=cmd_show)

    p_vendor = sub.add_parser("vendor", help="Download canonical rfcXXXX.txt into references/rfc/.")
    p_vendor.add_argument("--repo", help="Path to aioduct repository root (auto-detected by default).")
    p_vendor.add_argument("rfcs", nargs="+", help="RFC number(s) to vendor.")
    p_vendor.add_argument("--force", action="store_true", help="Overwrite existing vendored file.")
    p_vendor.set_defaults(func=cmd_vendor)

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
