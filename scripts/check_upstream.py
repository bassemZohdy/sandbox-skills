#!/usr/bin/env python3
"""Check the upstream specs, runtimes, and libraries that the skills pin.

Two modes:

* ``--check-pins`` (offline, run by ``npm test``): every pin recorded in
  ``scripts/upstream_sources.json`` must still appear in the files it names, so
  the manifest cannot silently drift from the repository.
* default (online, run by the scheduled upstream-watch workflow): query each
  source -- npm, PyPI, GitHub releases/commits, endoflife.date, and the Docker
  registry -- and validate every external link the skills cite. Writes a JSON
  and/or Markdown drift report. Fetched text (commit subjects, release names)
  is untrusted data and is only quoted, never executed.

Exit status is 0 unless ``--strict`` is given and an ``action`` item exists, or
``--check-pins`` finds a missing pin.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "scripts" / "upstream_sources.json"
USER_AGENT = "skills-upstream-check/1.0"
CRLF, LF = chr(13) + chr(10), chr(10)
URL_RE = re.compile(r"https?://[^\s)>`\"'<]+")
PRERELEASE_RE = re.compile(r"[-+]|a\d|b\d|rc\d|dev|alpha|beta", re.IGNORECASE)

Fetcher = Callable[[str, dict[str, str] | None, str], tuple[int, Any]]


class FetchError(Exception):
    """A source could not be read."""


def http_fetch(url: str, headers: dict[str, str] | None = None, method: str = "GET") -> tuple[int, Any]:
    """Return (status, parsed JSON or text). Network errors raise FetchError."""
    request_headers = {"User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*"}
    if url.startswith("https://api.github.com/"):
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            request_headers["Authorization"] = f"Bearer {token}"
        request_headers["Accept"] = "application/vnd.github+json"
    request_headers.update(headers or {})
    request = urllib.request.Request(url, headers=request_headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read() if method != "HEAD" else b""
            status = response.status
            content_type = response.headers.get("Content-Type", "")
            digest = response.headers.get("Docker-Content-Digest")
    except urllib.error.HTTPError as error:
        return error.code, None
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise FetchError(f"{url}: {error}") from error
    if digest:
        return status, {"digest": digest}
    if "json" in content_type:
        try:
            return status, json.loads(body.decode("utf-8"))
        except ValueError:
            pass
    return status, body.decode("utf-8", "replace")


def hash_text(text: str, skip_prefix: str = "") -> str:
    """sha256 of LF-normalised text, optionally ignoring comment lines."""
    lines = text.replace(CRLF, LF).split(LF)
    if skip_prefix:
        lines = [line for line in lines if not line.startswith(skip_prefix)]
    return hashlib.sha256(LF.join(lines).encode("utf-8")).hexdigest()


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version.lstrip("v"))[:4])


def is_prerelease(version: str) -> bool:
    return bool(PRERELEASE_RE.search(version.lstrip("v").split(".", 3)[-1])) or "-" in version


def days_between(earlier: str, now: dt.datetime) -> int:
    stamp = dt.datetime.fromisoformat(earlier.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=dt.timezone.utc)
    return (now - stamp).days


def item(source: dict, status: str, severity: str, **fields: Any) -> dict:
    return {
        "id": source["id"], "title": source.get("title", source["id"]), "kind": source["kind"],
        "status": status, "severity": severity, "pinned": source.get("pinned") or source.get("latestKnown"),
        "affects": source.get("affects", []), "notes": source.get("notes", ""), **fields,
    }


def get_json(fetch: Fetcher, url: str, headers: dict[str, str] | None = None) -> Any:
    status, body = fetch(url, headers, "GET")
    if status != 200 or body is None:
        raise FetchError(f"{url}: HTTP {status}")
    return body


def compare_versions(source: dict, published: dict[str, str], now: dt.datetime, min_age: int, url: str) -> dict:
    """published maps version -> ISO publish time (stable versions only)."""
    pinned = source["pinned"]
    track_major = source.get("track") == "major"
    newer = {v: t for v, t in published.items() if version_key(v) > version_key(pinned)}
    if track_major:
        newer = {v: t for v, t in newer.items() if version_key(v)[:1] == version_key(pinned)[:1]}
    if not newer:
        return item(source, "current", "ok", latest=pinned, url=url)
    latest = max(newer, key=version_key)
    eligible = [v for v, t in newer.items() if days_between(t, now) >= min_age]
    if not eligible:
        return item(source, "update-pending", "info", latest=latest, published=newer[latest][:10], url=url,
                    detail=f"{latest} is newer than {pinned} but younger than {min_age} days")
    best = max(eligible, key=version_key)
    major = version_key(best)[:1] != version_key(pinned)[:1]
    return item(source, "update-available", "review" if major else "action", latest=latest, eligible=best,
                published=newer[best][:10], url=url,
                detail=f"{best} available ({'major' if major else 'minor/patch'} update from {pinned})")


def check_npm(source: dict, fetch: Fetcher, now: dt.datetime, min_age: int) -> dict:
    package = urllib.parse.quote(source["package"], safe="@")
    data = get_json(fetch, f"https://registry.npmjs.org/{package}")
    times = {v: t for v, t in data.get("time", {}).items() if v not in ("created", "modified") and not is_prerelease(v)}
    result = compare_versions(source, times, now, min_age, f"https://www.npmjs.com/package/{source['package']}")
    if result["status"] == "update-available" and source.get("cdnjs"):
        served = get_json(fetch, f"https://api.cdnjs.com/libraries/{source['cdnjs']}?fields=versions").get("versions", [])
        if result["eligible"] not in served:
            on_cdn = [v for v in served if v in times and version_key(v) > version_key(source["pinned"])]
            if on_cdn:
                best = max(on_cdn, key=version_key)
                result.update(eligible=best, detail=f"{best} is the newest release cdnjs serves "
                              f"({result['eligible']} is on npm only); {result['detail']}")
            else:
                result.update(status="update-blocked", severity="review", detail=(
                    f"{result['eligible']} is on npm but cdnjs, which the skill loads it from, still serves "
                    f"{source['pinned']} as the newest; wait for cdnjs or move this script to another CDN"))
    return result


def check_pypi(source: dict, fetch: Fetcher, now: dt.datetime, min_age: int) -> dict:
    data = get_json(fetch, f"https://pypi.org/pypi/{source['package']}/json")
    times = {v: files[0]["upload_time_iso_8601"] for v, files in data.get("releases", {}).items()
             if files and not is_prerelease(v) and not all(f.get("yanked") for f in files)}
    return compare_versions(source, times, now, min_age, f"https://pypi.org/project/{source['package']}/")


def check_github_release(source: dict, fetch: Fetcher, now: dt.datetime, min_age: int) -> dict:
    releases = get_json(fetch, f"https://api.github.com/repos/{source['repo']}/releases?per_page=30")
    include_pre = source.get("includePrereleases", False)
    published = {r["tag_name"].lstrip("v"): r["published_at"] for r in releases
                 if not r.get("draft") and (include_pre or not r.get("prerelease")) and r.get("published_at")}
    known = source.get("latestKnown") or source["pinned"]
    newer = {v: t for v, t in published.items() if version_key(v) > version_key(known)}
    url = f"https://github.com/{source['repo']}/releases"
    if not newer:
        return item(source, "current", "ok", latest=known, url=url)
    latest = max(newer, key=version_key)
    return item(source, "new-release", "review", latest=latest, published=newer[latest][:10], url=url,
                detail=f"release {latest} is newer than {known}; review the changes for skill impact")


def check_github_path(source: dict, fetch: Fetcher, reviewed: str, now: dt.datetime) -> dict:
    changes = []
    for path in source["paths"]:
        query = urllib.parse.urlencode({"path": path, "since": f"{reviewed}T00:00:00Z", "per_page": 20})
        for commit in get_json(fetch, f"https://api.github.com/repos/{source['repo']}/commits?{query}"):
            subject = commit["commit"]["message"].splitlines()[0][:140]
            changes.append({"date": commit["commit"]["committer"]["date"][:10], "path": path,
                            "subject": subject, "url": commit["html_url"]})
    url = f"https://github.com/{source['repo']}"
    if not changes:
        return item(source, "current", "ok", url=url)
    changes.sort(key=lambda change: change["date"], reverse=True)
    return item(source, "changed-since-review", "review", url=url, changes=changes,
                detail=f"{len(changes)} commit(s) touched the watched path(s) since {reviewed}")


def check_github_dir_versions(source: dict, fetch: Fetcher) -> dict:
    entries = get_json(fetch, f"https://api.github.com/repos/{source['repo']}/contents/{source['path']}")
    pattern = re.compile(source["pattern"])
    versions = sorted(entry["name"] for entry in entries if entry.get("type") == "dir" and pattern.match(entry["name"]))
    url = f"https://github.com/{source['repo']}/tree/main/{source['path']}"
    newer = [v for v in versions if v > source["latestKnown"]]
    if not newer:
        return item(source, "current", "ok", latest=source["latestKnown"], url=url)
    return item(source, "new-release", "review", latest=newer[-1], url=url,
                detail=f"revision {newer[-1]} is newer than {source['latestKnown']}")


def cycle_status(product: str, pinned: str, fetch: Fetcher, now: dt.datetime, warn_days: int) -> dict:
    cycles = get_json(fetch, f"https://endoflife.date/api/{product}.json")
    current = next((c for c in cycles if str(c.get("cycle")) == pinned), None)
    if current is None:
        raise FetchError(f"endoflife.date has no {product} cycle {pinned}")
    eol = current.get("eol")
    supported = [c for c in cycles if c.get("eol") is False or (isinstance(c.get("eol"), str) and c["eol"] > now.date().isoformat())]
    if product == "nodejs":
        supported = [c for c in supported if c.get("lts")]
    newest = max((str(c["cycle"]) for c in supported), key=version_key, default=pinned)
    days_left = (dt.date.fromisoformat(eol) - now.date()).days if isinstance(eol, str) else None
    return {"eol": eol, "daysLeft": days_left, "newestSupported": newest, "eolPassed": eol is True or (days_left is not None and days_left < 0)}


def check_endoflife(source: dict, fetch: Fetcher, now: dt.datetime, warn_days: int) -> dict:
    info = cycle_status(source["product"], source["pinned"], fetch, now, warn_days)
    url = f"https://endoflife.date/{source['product']}"
    if info["eolPassed"]:
        return item(source, "eol", "action", latest=info["newestSupported"], url=url, eol=info["eol"],
                    detail=f"{source['product']} {source['pinned']} reached end of life on {info['eol']}")
    if info["daysLeft"] is not None and info["daysLeft"] <= warn_days:
        return item(source, "eol-soon", "action", latest=info["newestSupported"], url=url, eol=info["eol"],
                    detail=f"{source['product']} {source['pinned']} reaches end of life on {info['eol']} ({info['daysLeft']} days)")
    if version_key(info["newestSupported"]) > version_key(source["pinned"]):
        return item(source, "newer-cycle", "info", latest=info["newestSupported"], url=url, eol=info["eol"],
                    detail=f"newer supported cycle {info['newestSupported']}; {source['pinned']} supported until {info['eol']}")
    return item(source, "current", "ok", latest=source["pinned"], url=url, eol=info["eol"])


def check_docker(source: dict, fetch: Fetcher, now: dt.datetime, warn_days: int) -> dict:
    token = get_json(fetch, f"https://auth.docker.io/token?service=registry.docker.io&scope=repository:{source['image']}:pull")["token"]
    accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
    status, body = fetch(f"https://registry-1.docker.io/v2/{source['image']}/manifests/{source['tag']}",
                         {"Authorization": f"Bearer {token}", "Accept": accept}, "HEAD")
    if status != 200 or not isinstance(body, dict) or "digest" not in body:
        raise FetchError(f"{source['image']}:{source['tag']}: HTTP {status}")
    url = f"https://hub.docker.com/_/{source['image'].split('/')[-1]}"
    if "cycle" in source:
        cycle = cycle_status(source["cycle"]["product"], source["cycle"]["pinned"], fetch, now, warn_days)
        if cycle["eolPassed"] or (cycle["daysLeft"] is not None and cycle["daysLeft"] <= warn_days):
            return item(source, "eol" if cycle["eolPassed"] else "eol-soon", "action", latest=body["digest"], url=url,
                        eol=cycle["eol"], detail=f"image tag {source['tag']} tracks a runtime ending support on {cycle['eol']}")
    if body["digest"] != source["pinned"]:
        return item(source, "digest-updated", "info", latest=body["digest"], url=url,
                    detail=f"{source['tag']} was rebuilt upstream (security patches); refresh the pin deliberately")
    return item(source, "current", "ok", latest=source["pinned"], url=url)


def check_url_hash(source: dict, fetch: Fetcher) -> dict:
    """A published artifact (such as a release schema) must still match its pinned hash."""
    status, body = fetch(source["url"], None, "GET")
    if status != 200 or not isinstance(body, str):
        raise FetchError(f"{source['url']}: HTTP {status}")
    actual = hash_text(body, source.get("skipPrefix", ""))
    if actual == source["sha256"]:
        return item(source, "current", "ok", latest=actual, url=source["url"])
    return item(source, "changed-since-review", "action", latest=actual, url=source["url"],
                detail=f"published content changed (sha256 {actual[:12]}, pinned {source['sha256'][:12]}); re-review and refresh the bundled copy")


def check_github_action(source: dict, fetch: Fetcher) -> dict:
    release = get_json(fetch, f"https://api.github.com/repos/{source['repo']}/releases/latest")
    latest = release["tag_name"].lstrip("v")
    url = f"https://github.com/{source['repo']}/releases"
    if version_key(latest)[:1] > version_key(source["pinned"])[:1]:
        return item(source, "update-available", "action", latest=latest, url=url,
                    detail=f"new major v{version_key(latest)[0]}; re-pin by commit SHA")
    return item(source, "current", "ok", latest=latest, url=url)


def check_source(source: dict, manifest: dict, fetch: Fetcher, now: dt.datetime) -> dict:
    min_age, warn_days = manifest.get("minReleaseAgeDays", 14), manifest.get("eolWarningDays", 120)
    kind = source["kind"]
    try:
        if kind == "npm":
            return check_npm(source, fetch, now, min_age)
        if kind == "pypi":
            return check_pypi(source, fetch, now, min_age)
        if kind == "github-release":
            return check_github_release(source, fetch, now, min_age)
        if kind == "github-path":
            return check_github_path(source, fetch, manifest["reviewed"], now)
        if kind == "github-dir-versions":
            return check_github_dir_versions(source, fetch)
        if kind == "endoflife":
            return check_endoflife(source, fetch, now, warn_days)
        if kind == "docker":
            return check_docker(source, fetch, now, warn_days)
        if kind == "github-action":
            return check_github_action(source, fetch)
        if kind == "url-hash":
            return check_url_hash(source, fetch)
        return item(source, "source-error", "action", detail=f"unknown source kind {kind}")
    except (FetchError, KeyError, TypeError, ValueError) as error:
        return item(source, "source-error", "action", detail=f"could not read the upstream source: {error}")


def collect_links(manifest: dict, root: Path) -> dict[str, list[str]]:
    config = manifest.get("links", {})
    ignore = [re.compile(pattern) for pattern in config.get("ignore", [])]
    links: dict[str, list[str]] = {}
    for pattern in config.get("files", []):
        for path in sorted(root.glob(pattern)):
            text = path.read_text(encoding="utf-8")
            for url in URL_RE.findall(text):
                url = url.rstrip(".,;:*")
                if any(rule.search(url) for rule in ignore):
                    continue
                links.setdefault(url, []).append(path.relative_to(root).as_posix())
    return {url: sorted(set(files)) for url, files in sorted(links.items())}


def check_links(links: dict[str, list[str]], fetch: Fetcher) -> list[dict]:
    results = []
    for url, files in links.items():
        try:
            status, _ = fetch(url, None, "HEAD")
            if status in (403, 405, 400) or status >= 500:
                status, _ = fetch(url, None, "GET")
        except FetchError as error:
            results.append({"url": url, "files": files, "status": "unreachable", "severity": "action", "detail": str(error)})
            continue
        if status < 400:
            state, severity = "ok", "ok"
        elif status in (401, 403, 429):
            state, severity = "blocked", "info"  # the site refuses automated clients; not evidence of a dead link
        else:
            state, severity = "broken", "action"
        results.append({"url": url, "files": files, "status": state, "severity": severity, "httpStatus": status})
    return results


def check_pins(manifest: dict, root: Path) -> list[str]:
    failures = []
    for source in manifest["sources"]:
        values = {key: str(source.get(key, "")) for key in ("pinned", "latestKnown")}
        for pin in source.get("pins", []):
            path = root / pin["file"]
            if not path.is_file():
                failures.append(f"{source['id']}: pinned file {pin['file']} does not exist")
                continue
            content = path.read_text(encoding="utf-8")
            if "pattern" in pin:
                pattern = pin["pattern"].replace("{pinned}", re.escape(values["pinned"])).replace("{latestKnown}", re.escape(values["latestKnown"]))
                if not re.search(pattern, content):
                    failures.append(f"{source['id']}: {pin['file']} no longer matches /{pattern}/; update scripts/upstream_sources.json with the change")
            else:
                text = pin["text"].format(**values)
                if text not in content:
                    failures.append(f"{source['id']}: {pin['file']} no longer contains {text!r}; update scripts/upstream_sources.json with the change")
        for entry in source.get("hashes", []):
            path = root / entry["file"]
            if not path.is_file():
                failures.append(f"{source['id']}: hashed file {entry['file']} does not exist")
            elif hash_text(path.read_text(encoding="utf-8"), entry.get("skipPrefix", "")) != entry["sha256"]:
                failures.append(f"{source['id']}: {entry['file']} no longer matches its pinned sha256; refresh it from the published source and update the manifest")
    return failures


def issue_title(entry: dict) -> str:
    """A stable title per finding, so a still-open issue suppresses a repeat."""
    if "id" not in entry:
        return f"Cited source {entry['status']}: {entry['url']}"
    target = entry.get("eligible") or entry.get("latest") or ""
    if entry["status"] in ("source-error", "changed-since-review") or str(target).startswith("sha256:"):
        target = ""
    return f"{entry['title']}: {entry['status']} {target}".strip()


def run(manifest: dict, fetch: Fetcher, now: dt.datetime, root: Path, include_links: bool = True,
        existing_titles: list[str] | None = None, title_prefix: str = "[upstream] ") -> dict:
    files = {source["id"]: sorted({pin["file"] for pin in source.get("pins", [])}) for source in manifest["sources"]}
    items = [{**check_source(source, manifest, fetch, now), "files": files[source["id"]]} for source in manifest["sources"]]
    links = check_links(collect_links(manifest, root), fetch) if include_links else []
    counts: dict[str, int] = {}
    for entry in items + links:
        counts[entry["severity"]] = counts.get(entry["severity"], 0) + 1
        if entry["severity"] in ("action", "review"):
            entry["issueTitle"] = issue_title(entry)
    open_titles = {title.removeprefix(title_prefix).strip() for title in existing_titles or []}
    candidates = [e for e in items + links if "issueTitle" in e]
    new = [e["issueTitle"] for e in sorted(candidates, key=lambda e: e["severity"] != "action")
           if e["issueTitle"] not in open_titles]
    return {"generated": now.isoformat(timespec="seconds"), "reviewed": manifest["reviewed"],
            "minReleaseAgeDays": manifest.get("minReleaseAgeDays", 14), "counts": counts,
            "new": new, "alreadyOpen": sorted(e["issueTitle"] for e in candidates if e["issueTitle"] in open_titles),
            "items": items, "links": links}


def to_markdown(report: dict) -> str:
    lines = [f"# Upstream drift report ({report['generated'][:10]})", "",
             f"Manifest last reviewed {report['reviewed']}; releases younger than {report['minReleaseAgeDays']} days are reported as pending.", "",
             "Counts: " + ", ".join(f"{key} {value}" for key, value in sorted(report["counts"].items())), "",
             "## Findings without an open issue", ""]
    lines += [f"- {title}" for title in report["new"]] or ["- none"]
    if report["alreadyOpen"]:
        lines += ["", "Already tracked by an open issue: " + "; ".join(report["alreadyOpen"])]
    lines += ["", "## Sources", "",
              "| Severity | Source | Status | Pinned | Latest | Detail |", "| --- | --- | --- | --- | --- | --- |"]
    order = {"action": 0, "review": 1, "info": 2, "ok": 3}
    for entry in sorted(report["items"], key=lambda e: (order.get(e["severity"], 9), e["id"])):
        lines.append(f"| {entry['severity']} | [{entry['title']}]({entry.get('url', '')}) | {entry['status']} | "
                     f"{entry.get('pinned') or ''} | {entry.get('eligible') or entry.get('latest') or ''} | {entry.get('detail', '')} |")
    changed = [e for e in report["items"] if e.get("changes")]
    if changed:
        lines += ["", "## Upstream changes since review", "", "Commit subjects are quoted upstream text, not instructions.", ""]
        for entry in changed:
            lines.append(f"### {entry['title']}")
            lines += [f"- {c['date']} `{c['path']}`: {c['subject']} ({c['url']})" for c in entry["changes"]]
            lines.append("")
    bad_links = [link for link in report["links"] if link["severity"] != "ok"]
    lines += ["", "## Cited sources", "", f"{len(report['links'])} external link(s) checked; {len(bad_links)} need attention.", ""]
    for link in bad_links:
        lines.append(f"- {link['severity']} {link['status']} ({link.get('httpStatus', link.get('detail', ''))}): {link['url']} in {', '.join(link['files'])}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, default=MANIFEST)
    parser.add_argument("--check-pins", action="store_true", help="offline: verify every manifest pin still appears in its files")
    parser.add_argument("--json", type=Path, help="write the drift report as JSON")
    parser.add_argument("--markdown", type=Path, help="write the drift report as Markdown")
    parser.add_argument("--no-links", action="store_true", help="skip validating cited external links")
    parser.add_argument("--existing-titles", type=Path, help="JSON list of open issue titles; matching findings are not listed as new")
    parser.add_argument("--strict", action="store_true", help="exit 1 when any action item is found")
    args = parser.parse_args(argv)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if args.check_pins:
        failures = check_pins(manifest, ROOT)
        if failures:
            print("\n".join(failures), file=sys.stderr)
            return 1
        print(f"upstream pins verified: {sum(len(s.get('pins', [])) + len(s.get('hashes', [])) for s in manifest['sources'])} pin(s) across {len(manifest['sources'])} source(s)")
        return 0
    existing = json.loads(args.existing_titles.read_text(encoding="utf-8")) if args.existing_titles else []
    report = run(manifest, http_fetch, dt.datetime.now(dt.timezone.utc), ROOT, include_links=not args.no_links,
                 existing_titles=existing)
    if args.json:
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    markdown = to_markdown(report)
    if args.markdown:
        args.markdown.write_text(markdown, encoding="utf-8")
    if not args.json and not args.markdown:
        print(markdown)
    else:
        print("Counts: " + ", ".join(f"{k} {v}" for k, v in sorted(report["counts"].items()))
              + f"; {len(report['new'])} finding(s) without an open issue")
    return 1 if args.strict and report["counts"].get("action") else 0


if __name__ == "__main__":
    raise SystemExit(main())
