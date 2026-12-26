"""Offline tests for scripts/check_upstream.py with an injected fetcher."""

from __future__ import annotations

import datetime as dt
import json
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

import check_upstream as cu  # noqa: E402

NOW = dt.datetime(2026, 11, 6, tzinfo=dt.timezone.utc)
MANIFEST = {"reviewed": "2026-11-01", "minReleaseAgeDays": 14, "eolWarningDays": 120}


def fake(routes: dict[str, object]):
    """Return a fetcher answering the first route whose key prefixes the URL."""
    calls = []

    def fetch(url, headers=None, method="GET"):
        calls.append((method, url))
        for prefix, answer in routes.items():
            if url.startswith(prefix):
                if isinstance(answer, Exception):
                    raise answer
                return answer if isinstance(answer, tuple) else (200, answer)
        return 404, None

    fetch.calls = calls
    return fetch


def npm_times(**versions):
    return {"time": {"created": "2020-01-01T00:00:00Z", "modified": "2026-11-01T00:00:00Z", **versions}}


class VersionTests(unittest.TestCase):
    def test_version_key_and_prerelease(self):
        self.assertGreater(cu.version_key("v1.10.0"), cu.version_key("1.9.9"))
        self.assertTrue(cu.is_prerelease("8.0.0-rc.1"))
        self.assertTrue(cu.is_prerelease("6.0.4b1"))
        self.assertFalse(cu.is_prerelease("4.26.0"))


class NpmTests(unittest.TestCase):
    source = {"id": "lib", "kind": "npm", "package": "lib", "pinned": "1.2.0"}

    def check(self, source, routes):
        return cu.check_source(source, MANIFEST, fake(routes), NOW)

    def test_current_when_no_newer_stable_release(self):
        result = self.check(self.source, {"https://registry.npmjs.org/lib": npm_times(**{"1.2.0": "2026-01-01T00:00:00Z", "1.3.0-beta.1": "2026-10-01T00:00:00Z"})})
        self.assertEqual(result["status"], "current")

    def test_young_release_is_pending_not_actionable(self):
        result = self.check(self.source, {"https://registry.npmjs.org/lib": npm_times(**{"1.2.1": "2026-11-01T00:00:00Z"})})
        self.assertEqual((result["status"], result["severity"]), ("update-pending", "info"))

    def test_aged_patch_is_action_and_major_is_review(self):
        times = npm_times(**{"1.2.5": "2026-09-01T00:00:00Z", "2.0.0": "2026-09-02T00:00:00Z"})
        result = self.check(self.source, {"https://registry.npmjs.org/lib": times})
        self.assertEqual((result["status"], result["severity"], result["eligible"]), ("update-available", "review", "2.0.0"))
        tracked = self.check({**self.source, "track": "major"}, {"https://registry.npmjs.org/lib": times})
        self.assertEqual((tracked["severity"], tracked["eligible"]), ("action", "1.2.5"))

    def test_release_missing_from_cdnjs_is_blocked(self):
        source = {**self.source, "track": "major", "cdnjs": "lib"}
        routes = {"https://registry.npmjs.org/lib": npm_times(**{"1.3.0": "2026-08-01T00:00:00Z"}),
                  "https://api.cdnjs.com/libraries/lib": {"versions": ["1.2.0", "1.1.0"]}}
        result = self.check(source, routes)
        self.assertEqual((result["status"], result["severity"]), ("update-blocked", "review"))

    def test_cdnjs_newest_served_release_is_offered(self):
        source = {**self.source, "cdnjs": "lib"}
        routes = {"https://registry.npmjs.org/lib": npm_times(**{"1.2.3": "2026-08-01T00:00:00Z", "1.3.0": "2026-08-02T00:00:00Z"}),
                  "https://api.cdnjs.com/libraries/lib": {"versions": ["1.2.3", "1.2.0"]}}
        result = self.check(source, routes)
        self.assertEqual((result["status"], result["eligible"]), ("update-available", "1.2.3"))

    def test_unreachable_source_is_reported_not_passed(self):
        result = self.check(self.source, {"https://registry.npmjs.org/": cu.FetchError("offline")})
        self.assertEqual((result["status"], result["severity"]), ("source-error", "action"))
        missing = self.check(self.source, {})
        self.assertEqual(missing["status"], "source-error")


class PypiTests(unittest.TestCase):
    def test_yanked_and_prerelease_versions_are_ignored(self):
        source = {"id": "p", "kind": "pypi", "package": "p", "pinned": "6.0.3"}
        data = {"releases": {
            "6.0.3": [{"upload_time_iso_8601": "2025-01-01T00:00:00Z"}],
            "6.0.4": [{"upload_time_iso_8601": "2026-09-01T00:00:00Z", "yanked": True}],
            "6.1.0rc1": [{"upload_time_iso_8601": "2026-09-01T00:00:00Z"}],
        }}
        result = cu.check_source(source, MANIFEST, fake({"https://pypi.org/pypi/p/json": data}), NOW)
        self.assertEqual(result["status"], "current")


class GithubTests(unittest.TestCase):
    def test_release_newer_than_known_needs_review(self):
        source = {"id": "spec", "kind": "github-release", "repo": "o/r", "latestKnown": "1.0.1"}
        releases = [{"tag_name": "v1.1.0", "published_at": "2026-10-01T00:00:00Z", "prerelease": True},
                    {"tag_name": "v1.0.1", "published_at": "2026-05-28T00:00:00Z"}]
        routes = {"https://api.github.com/repos/o/r/releases": releases}
        self.assertEqual(cu.check_source(source, MANIFEST, fake(routes), NOW)["status"], "current")
        result = cu.check_source({**source, "includePrereleases": True}, MANIFEST, fake(routes), NOW)
        self.assertEqual((result["status"], result["latest"]), ("new-release", "1.1.0"))

    def test_path_commits_since_review_are_quoted(self):
        source = {"id": "ref", "kind": "github-path", "repo": "o/r", "paths": ["dsl.md"]}
        commit = {"commit": {"message": "Rename a2a methods\n\nbody", "committer": {"date": "2026-11-03T00:00:00Z"}},
                  "html_url": "https://github.com/o/r/commit/abc"}
        fetch = fake({"https://api.github.com/repos/o/r/commits": [commit]})
        result = cu.check_source(source, MANIFEST, fetch, NOW)
        self.assertEqual(result["status"], "changed-since-review")
        self.assertEqual(result["changes"][0]["subject"], "Rename a2a methods")
        self.assertIn("since=2026-11-01T00%3A00%3A00Z", fetch.calls[0][1])

    def test_directory_revisions(self):
        source = {"id": "mcp", "kind": "github-dir-versions", "repo": "o/r", "path": "docs/specification",
                  "pattern": r"^\d{4}-\d{2}-\d{2}$", "latestKnown": "2026-07-28"}
        entries = [{"name": n, "type": "dir"} for n in ("2025-11-25", "2026-07-28", "draft", "2027-01-15")]
        result = cu.check_source(source, MANIFEST, fake({"https://api.github.com/repos/o/r/contents/": entries}), NOW)
        self.assertEqual((result["status"], result["latest"]), ("new-release", "2027-01-15"))

    def test_action_major(self):
        source = {"id": "a", "kind": "github-action", "repo": "actions/x", "pinned": "7"}
        routes = {"https://api.github.com/repos/actions/x/releases/latest": {"tag_name": "v8.0.0"}}
        self.assertEqual(cu.check_source(source, MANIFEST, fake(routes), NOW)["status"], "update-available")


class LifecycleTests(unittest.TestCase):
    cycles = [{"cycle": "26", "lts": "2026-10-20", "eol": "2029-04-30"},
              {"cycle": "24", "lts": "2025-10-28", "eol": "2028-04-30"},
              {"cycle": "25", "lts": False, "eol": "2026-06-01"},
              {"cycle": "20", "lts": "2023-10-24", "eol": "2026-04-30"}]

    def check(self, pinned, cycles=None):
        source = {"id": "node", "kind": "endoflife", "product": "nodejs", "pinned": pinned}
        return cu.check_source(source, MANIFEST, fake({"https://endoflife.date/api/nodejs.json": cycles or self.cycles}), NOW)

    def test_eol_passed_is_action(self):
        self.assertEqual((self.check("20")["status"], self.check("20")["severity"]), ("eol", "action"))

    def test_newer_lts_is_info(self):
        result = self.check("24")
        self.assertEqual((result["status"], result["latest"]), ("newer-cycle", "26"))

    def test_eol_soon_is_action(self):
        cycles = [{"cycle": "24", "lts": "x", "eol": "2027-01-15"}]
        self.assertEqual(self.check("24", cycles)["status"], "eol-soon")

    def test_unknown_cycle_is_source_error(self):
        self.assertEqual(self.check("18")["status"], "source-error")


class DockerTests(unittest.TestCase):
    source = {"id": "img", "kind": "docker", "image": "library/python", "tag": "3.13-slim", "pinned": "sha256:aaa"}

    def routes(self, digest):
        return {"https://auth.docker.io/token": {"token": "t"},
                "https://registry-1.docker.io/v2/library/python/manifests/3.13-slim": (200, {"digest": digest})}

    def test_digest_match_and_rebuild(self):
        self.assertEqual(cu.check_source(self.source, MANIFEST, fake(self.routes("sha256:aaa")), NOW)["status"], "current")
        rebuilt = cu.check_source(self.source, MANIFEST, fake(self.routes("sha256:bbb")), NOW)
        self.assertEqual((rebuilt["status"], rebuilt["severity"]), ("digest-updated", "info"))

    def test_runtime_eol_overrides_digest(self):
        source = {**self.source, "cycle": {"product": "python", "pinned": "3.13"}}
        routes = {**self.routes("sha256:aaa"), "https://endoflife.date/api/python.json": [{"cycle": "3.13", "eol": "2027-01-01"}]}
        self.assertEqual(cu.check_source(source, MANIFEST, fake(routes), NOW)["status"], "eol-soon")


class LinkAndPinTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "skill").mkdir()
        (self.root / "skill" / "SKILL.md").write_text(
            "See <https://good.test/spec>, [dead](https://dead.test/x).\n"
            "`https://in-code.test/ok` and https://api.example.com/ignored and https://good.test/spec.\n"
            "Pinned lib@1.2.0 here.\n", encoding="utf-8")
        self.manifest = {"links": {"files": ["*/SKILL.md"], "ignore": [r"example\.com"]},
                         "sources": [{"id": "lib", "pinned": "1.2.0", "pins": [{"file": "skill/SKILL.md", "text": "lib@{pinned}"}]}]}

    def tearDown(self):
        self.tmp.cleanup()

    def test_collects_unique_links_and_honours_ignore(self):
        links = cu.collect_links(self.manifest, self.root)
        self.assertEqual(set(links), {"https://good.test/spec", "https://dead.test/x", "https://in-code.test/ok"})
        self.assertEqual(links["https://good.test/spec"], ["skill/SKILL.md"])

    def test_link_statuses(self):
        fetch = fake({"https://good.test": (200, ""), "https://dead.test": (404, None), "https://in-code.test": (403, None)})
        results = {r["url"]: r for r in cu.check_links(cu.collect_links(self.manifest, self.root), fetch)}
        self.assertEqual(results["https://good.test/spec"]["status"], "ok")
        self.assertEqual((results["https://dead.test/x"]["status"], results["https://dead.test/x"]["severity"]), ("broken", "action"))
        self.assertEqual(results["https://in-code.test/ok"]["status"], "blocked")
        self.assertIn(("GET", "https://in-code.test/ok"), fetch.calls)  # HEAD refusal retried with GET

    def test_pin_check_reports_drift(self):
        self.assertEqual(cu.check_pins(self.manifest, self.root), [])
        self.manifest["sources"][0]["pinned"] = "1.3.0"
        self.assertIn("no longer contains 'lib@1.3.0'", cu.check_pins(self.manifest, self.root)[0])
        self.manifest["sources"][0]["pins"][0]["file"] = "missing.md"
        self.assertIn("does not exist", cu.check_pins(self.manifest, self.root)[0])

    def test_report_markdown_lists_actions_first(self):
        self.manifest["reviewed"] = "2026-11-01"
        self.manifest["sources"] = [
            {"id": "ok", "kind": "npm", "package": "ok", "pinned": "1.0.0"},
            {"id": "old", "kind": "npm", "package": "old", "pinned": "1.0.0"},
        ]
        fetch = fake({"https://registry.npmjs.org/ok": npm_times(**{"1.0.0": "2025-01-01T00:00:00Z"}),
                      "https://registry.npmjs.org/old": npm_times(**{"1.0.1": "2026-01-01T00:00:00Z"}),
                      "https://": (200, "")})
        report = cu.run(self.manifest, fetch, NOW, self.root)
        self.assertEqual(report["counts"], {"action": 1, "ok": 4})
        markdown = cu.to_markdown(report)
        self.assertLess(markdown.index("| action |"), markdown.index("| ok |"))
        json.dumps(report)  # serialisable
        self.assertEqual(report["new"], ["old: update-available 1.0.1"])
        self.assertIn("- old: update-available 1.0.1", markdown)

    def test_open_issue_suppresses_repeat_finding(self):
        self.manifest.update(reviewed="2026-11-01", sources=[{"id": "old", "title": "old", "kind": "npm", "package": "old", "pinned": "1.0.0"}])
        fetch = fake({"https://registry.npmjs.org/old": npm_times(**{"1.0.1": "2026-01-01T00:00:00Z"}),
                      "https://dead.test": (404, None), "https://": (200, "")})
        report = cu.run(self.manifest, fetch, NOW, self.root, existing_titles=["[upstream] old: update-available 1.0.1"])
        self.assertEqual(report["new"], ["Cited source broken: https://dead.test/x"])
        self.assertEqual(report["alreadyOpen"], ["old: update-available 1.0.1"])
        self.assertEqual(report["items"][0]["files"], [])

    def test_issue_titles_are_stable(self):
        base = {"id": "x", "title": "X", "severity": "action"}
        self.assertEqual(cu.issue_title({**base, "status": "source-error", "latest": None}), "X: source-error")
        self.assertEqual(cu.issue_title({**base, "status": "eol", "latest": "sha256:abc"}), "X: eol")
        self.assertEqual(cu.issue_title({**base, "status": "eol", "latest": "26"}), "X: eol 26")


class HashAndPatternPinTests(unittest.TestCase):
    def test_regex_pins_and_hash_pins_detect_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "ci.yml").write_text("uses: actions/x@" + "a" * 40 + " # v7" + chr(10), encoding="utf-8")
            (root / "schema.yaml").write_text("# header" + chr(10) + "body: 1" + chr(10), encoding="utf-8")
            digest = cu.hash_text("# header" + chr(10) + "body: 1" + chr(10), "#")
            manifest = {"sources": [{"id": "x", "pinned": "7", "pins": [{"file": "ci.yml", "pattern": "actions/x@[0-9a-f]{40} # v{pinned}"}],
                                      "hashes": [{"file": "schema.yaml", "sha256": digest, "skipPrefix": "#"}]}]}
            self.assertEqual(cu.check_pins(manifest, root), [])
            manifest["sources"][0]["pinned"] = "8"
            self.assertIn("no longer matches", cu.check_pins(manifest, root)[0])
            manifest["sources"][0]["pinned"] = "7"
            (root / "schema.yaml").write_text("# other header" + chr(10) + "body: 2" + chr(10), encoding="utf-8")
            self.assertIn("pinned sha256", cu.check_pins(manifest, root)[0])

    def test_hash_ignores_comments_and_line_endings(self):
        crlf = "# a" + chr(13) + chr(10) + "x: 1" + chr(13) + chr(10)
        lf = "# different" + chr(10) + "x: 1" + chr(10)
        self.assertEqual(cu.hash_text(crlf, "#"), cu.hash_text(lf, "#"))
        self.assertNotEqual(cu.hash_text(crlf), cu.hash_text(lf))

    def test_published_artifact_must_match_its_pinned_hash(self):
        body = "# c" + chr(10) + "type: object" + chr(10)
        source = {"id": "schema", "kind": "url-hash", "url": "https://example.test/s.yaml", "sha256": cu.hash_text(body, "#"), "skipPrefix": "#"}
        ok = cu.check_source(source, MANIFEST, fake({"https://example.test/": (200, body)}), NOW)
        self.assertEqual(ok["status"], "current")
        changed = cu.check_source(source, MANIFEST, fake({"https://example.test/": (200, body + "extra: 1" + chr(10))}), NOW)
        self.assertEqual((changed["status"], changed["severity"]), ("changed-since-review", "action"))
        missing = cu.check_source(source, MANIFEST, fake({}), NOW)
        self.assertEqual(missing["status"], "source-error")


class RepositoryManifestTests(unittest.TestCase):
    def test_repository_pins_are_current(self):
        manifest = json.loads(cu.MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual(cu.check_pins(manifest, cu.ROOT), [])
        ids = [source["id"] for source in manifest["sources"]]
        self.assertEqual(len(ids), len(set(ids)), "source ids must be unique")
        kinds = {"npm", "pypi", "github-release", "github-path", "github-dir-versions", "endoflife", "docker", "github-action", "url-hash"}
        self.assertTrue({source["kind"] for source in manifest["sources"]} <= kinds)


if __name__ == "__main__":
    unittest.main()
