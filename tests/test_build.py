# 4P3X AI™ · © 2026 Kyzel Kreates™
"""Run after python build.py. All test outputs stay in temporary directories."""

import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import build
from tools import package_release as release
from tools.worlds import MAX_BYTES, load_pack, template, validate


class TemporaryOutputs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.temp = Path(folder.name).resolve()
        self.pack = self.temp / "world.json"
        self.output = self.temp / "index.html"

    def cli(self, tool, *args, success=True):
        result = subprocess.run(
            [sys.executable, str(ROOT / tool), *args],
            cwd=self.temp,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
        )
        self.assertEqual(result.returncode, 0 if success else 2, result.stderr[:500])
        self.assertNotIn("Traceback", result.stderr)
        return result.stdout


class BuildTests(TemporaryOutputs):
    @classmethod
    def setUpClass(cls):
        cls.release = build.DEFAULT_OUTPUT.read_bytes()
        cls.page = cls.release.decode("utf-8")
        cls.scripts = re.findall(r"<script>(.*?)</script>", cls.page, re.DOTALL)

    def test_reproducible_release(self):
        digest = hashlib.sha256(self.release).hexdigest()
        self.assertEqual(build.build(self.output), digest)
        self.assertEqual(build.build(self.output), digest)
        self.assertTrue(
            self.output.read_bytes() == self.release, "Rebuild differs from shipped HTML"
        )
        self.assertNotIn(b"\r", self.release)
        self.assertIn(f"Classic Edition v{build.VERSION}</title>", self.page)
        self.assertIn(f"v{build.VERSION} · OFFLINE", self.page)

    def test_project_and_vendor_attribution(self):
        vendor, game = self.scripts
        self.assertTrue(game.startswith(build.BANNER))
        self.assertIn(build.BRAND, self.page)
        self.assertEqual(vendor.encode("utf-8"), build.pinned("vendor/three.js"))
        self.assertNotIn(build.BRAND, vendor)

    def test_notice_consistency(self):
        script, notice = build.vendor_script()
        self.assertTrue(script.startswith("/*" + notice + "*/"))
        self.assertIn(notice, self.page.split('id="credits">')[1].split("</script>")[0])
        with (
            patch.object(build, "pinned", return_value=script.encode()),
            patch.object(build, "read", return_value="Different notice"),
        ):
            with self.assertRaisesRegex(ValueError, "notice"):
                build.vendor_script()

    def test_start_instructions_precede_scripts(self):
        section = self.page.split('<main id="ui">')[1].split("</main>")[0]
        self.assertIn("extract it first", section)
        self.assertIn("Downloads", section)
        self.assertLess(self.page.index(section), self.page.index("<script"))

    def test_world_payload_and_local_assets(self):
        match = re.search(
            r'<script type="application/json" id="classic-data">(.*?)</script>',
            self.page,
            re.DOTALL,
        )
        self.assertIsNotNone(match)
        payload = json.loads(match.group(1))
        self.assertEqual(len(payload["worldMetadata"]), 200)
        self.assertEqual(len(payload["roster"]), 1990)
        self.assertNotIn("voice", payload)
        self.assertEqual(len(payload["pieceProfiles"]), 124)
        self.assertTrue(all(len(row) == 64 for row in payload["pieceProfiles"]))
        self.assertEqual(payload["saveKey"], build.SAVE_KEY)
        self.assertNotIn("data:audio/", self.page)
        self.assertNotIn("data:image/webp", self.page)
        self.assertIn(build.read("LICENSE"), self.page)
        self.assertNotIn("<", match.group(1))

    def test_normalised_text_assets_and_tamper_detection(self):
        asset = "assets/fonts/barlow-condensed-OFL.txt"
        local = self.temp / asset
        local.parent.mkdir(parents=True)
        original = build.pinned(asset)
        local.write_bytes(original.replace(b"\n", b"\r\n"))
        with patch.object(build, "ROOT", self.temp):
            self.assertEqual(build.pinned(asset), original)
            local.write_bytes(original + b"!")
            with self.assertRaisesRegex(ValueError, "integrity"):
                build.pinned(asset)
        with self.assertRaisesRegex(ValueError, "Unlisted"):
            build.pinned("../other.js")

    def test_manifest_and_section_allowlists(self):
        with patch.object(build, "read", return_value='{"voice":[13],"fontOrder":["../other"]}'):
            with self.assertRaisesRegex(ValueError, "manifest"):
                build.resources()
        with self.assertRaisesRegex(ValueError, "source layout"):
            build.source_sections("game", build.GAME[:-1])

    def test_javascript_syntax_and_exactness(self):
        self.assertEqual(len(self.scripts), 2)
        js = build.DEFAULT_OUTPUT.with_name("check.js").read_bytes()
        self.assertTrue(js == self.scripts[1].encode("utf-8"), "Stale dist/check.js")
        for script in self.scripts:
            subprocess.run(["node", "--check"], input=script.encode("utf-8"), check=True)

    def test_policy_matches_both_inline_scripts(self):
        self.assertEqual(len(self.scripts), 2)
        policy = re.search(
            r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', self.page
        )
        self.assertIsNotNone(policy)
        self.assertLess(policy.start(), self.page.index("<script"))
        hashes = [
            base64.b64encode(hashlib.sha256(s.encode("utf-8")).digest()).decode("ascii")
            for s in self.scripts
        ]
        directives = policy.group(1).split(";")
        self.assertIn("script-src " + " ".join(f"'sha256-{h}'" for h in hashes), directives)
        for name in ("default-src", "connect-src", "base-uri", "form-action"):
            self.assertIn(name + " 'none'", directives)
        self.assertFalse(
            re.search(
                r'<(?:script|link|img|iframe)\b[^>]*(?:href|src)\s*=\s*["\']?(?!data:)[a-z/]',
                self.page,
                re.I,
            )
        )
        self.assertFalse(
            re.search(
                r"\b(?:fetch|XMLHttpRequest|WebSocket|sendBeacon|EventSource)\s*\(", self.scripts[1]
            )
        )

    def test_alternate_build_never_changes_release_or_sibling_script(self):
        self.pack.write_text(json.dumps(template(42)), encoding="utf-8")
        backup = self.output.with_name("check.js")
        backup.write_bytes(b"keep")
        build.build(self.output, world_pack=self.pack)
        self.assertNotEqual(
            hashlib.sha256(self.output.read_bytes()).digest(), hashlib.sha256(self.release).digest()
        )
        self.assertEqual(backup.read_bytes(), b"keep")
        self.cli("build.py", "--world-pack", self.pack, success=False)
        self.cli("build.py", "--version", build.VERSION + "-custom", success=False)
        self.assertTrue(build.DEFAULT_OUTPUT.read_bytes() == self.release)

    def test_reject_version_and_output_mistakes(self):
        for value in [
            None,
            2,
            "",
            "2",
            "2.0.0\n",
            "2.0.0</title>",
            "2.0.0-rc..1",
            "2.0.0-" + "a" * 50,
        ]:
            with self.subTest(version=value), self.assertRaises(ValueError):
                build.build(self.output, version=value)
        self.output.write_bytes(b"<title>Unrelated</title>")
        for name in [self.temp / "check.js", self.output, ROOT / "src" / "unwanted.html"]:
            with self.subTest(file=name), self.assertRaises(ValueError):
                build.build(name)
        self.assertEqual(self.output.read_bytes(), b"<title>Unrelated</title>")
        alt = self.temp / "alt.html"
        build.build(alt, version="2.0.0-rc.2")
        with self.assertRaises(ValueError):
            build.build(alt)

    def test_preserve_existing_unrelated_script(self):
        script = self.output.with_name("check.js")
        script.write_bytes(b"local notes")
        with patch.object(build, "DEFAULT_OUTPUT", self.output):
            with self.assertRaisesRegex(ValueError, "unrelated check.js"):
                build.build(self.output)
        self.assertEqual(script.read_bytes(), b"local notes")
        self.assertFalse(self.output.exists())

    def test_reject_symbolic_link_targets(self):
        target = self.temp / "protected"
        target.write_bytes(b"keep")
        try:
            self.output.symlink_to(target)
            self.pack.symlink_to(target)
        except (OSError, NotImplementedError):
            self.skipTest("Symlinks unavailable for this account")
        with self.assertRaises(ValueError):
            build.build(self.output)
        with self.assertRaises(ValueError):
            load_pack(self.pack)
        self.assertEqual(target.read_bytes(), b"keep")

    def test_failed_replace_keeps_original_and_cleans_up(self):
        self.output.write_bytes(b"keep")
        with patch("build.os.replace", side_effect=OSError("read only")):
            with self.assertRaises(OSError):
                build.atomic_write(self.output, b"changed")
        self.assertEqual(self.output.read_bytes(), b"keep")
        self.assertEqual(list(self.temp.iterdir()), [self.output])


class PackageTests(TemporaryOutputs):
    def test_inventory_boundaries(self):
        for entry in (
            "../other",
            ".",
            "/other",
            "qa/test",
            ".env",
            "dist/test.html",
            "a.save.json",
        ):
            with self.subTest(entry=entry), patch.object(build, "read", return_value=entry):
                with self.assertRaisesRegex(ValueError, "Invalid release"):
                    release.read_sources()

    def test_inventory_rejects_duplicate_paths(self):
        with patch.object(build, "read", return_value="README.md\nreadme.md"):
            with self.assertRaisesRegex(ValueError, "Invalid release"):
                release.read_sources()

    def test_stale_candidate_fails_before_writing(self):
        stale = self.temp / "stale.html"
        stale.write_bytes(b"yesterday")
        with patch.object(build, "DEFAULT_OUTPUT", stale):
            with self.assertRaisesRegex(ValueError, "Stale game"):
                release.package(self.temp / "package")
        self.assertFalse((self.temp / "package").exists())

    def test_changed_digest_refuses_release(self):
        original = build.read

        def read(relative):
            return "old candidate" if relative == "docs/PLAYABLE.sha256" else original(relative)

        with patch.object(build, "read", side_effect=read):
            with self.assertRaisesRegex(ValueError, "Candidate digest"):
                release.package(self.temp / "package")
        self.assertFalse((self.temp / "package").exists())


class WorldTests(TemporaryOutputs):
    def test_lantern_harbour_showcase(self):
        pack = load_pack(ROOT / "docs" / "lantern-harbour.json")
        self.assertEqual(list(pack), ["42"])
        characters = pack["42"]["characters"]
        self.assertEqual(len(characters), 10)
        for character in characters:
            self.assertEqual(len(character["parts"]), 10, character["name"])

    def test_readme_commands_and_no_clobber(self):
        self.cli("tools/worlds.py", "template", self.pack, "--slot", "042", success=False)
        self.assertFalse(self.pack.exists())
        self.cli("tools/worlds.py", "template", self.pack, "--slot", "42")
        original = self.pack.read_bytes()
        self.cli("tools/worlds.py", "template", self.pack, success=False)
        self.assertEqual(self.pack.read_bytes(), original)
        self.assertIn(
            "Valid world overrides: 1", self.cli("tools/worlds.py", "validate", self.pack)
        )
        self.cli("build.py", "--world-pack", self.pack, "--output", "custom/index.html")
        page = (self.temp / "custom/index.html").read_text(encoding="utf-8")
        self.assertIn('"custom":{"42":', page)
        self.assertFalse((self.temp / "custom/check.js").exists())

    def test_boundaries(self):
        self.assertEqual(len(validate(template(199))["199"]["characters"]), 10)
        for slot in [0, -1, 200, "10.1", "۰۲", "01", "+1", " 1", "1 ", "__proto__", "constructor"]:
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                template(slot)
        for data in [None, [], {"1": {}}, {1: template(1)["1"]}]:
            with self.assertRaises(ValueError):
                validate(data)

    def test_schema(self):
        for invalid in ["extra", "missing", "theme", "parts", "type", "characters"]:
            data = template(1)
            row = data["1"]
            person = row["characters"][0]
            if invalid == "extra":
                person["__proto__"] = {}
            elif invalid == "missing":
                del person["name"]
            elif invalid == "theme":
                person["theme"] = "x" * 41
            elif invalid == "parts":
                person["parts"].pop()
            elif invalid == "type":
                person["parts"] = "0123456789"
            elif invalid == "characters":
                row["characters"].append(person)
            with self.subTest(case=invalid), self.assertRaises(ValueError):
                validate(data)

    def test_unicode_and_markup(self):
        data = template(1)
        parts = data["1"]["characters"][0]["parts"]
        for value in ["123", "♟", "歯車", "L’été", "A" * 35]:
            parts[0] = value
            self.assertEqual(validate(data), data)
        for value in [
            None,
            "",
            " ",
            " leading",
            "x\n",
            "<img>",
            "&amp;",
            "A" * 36,
            "x\u202e",
            "\ud800",
            "\x00",
        ]:
            parts[0] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate(data)

    def test_duplicate_deep_invalid_and_oversized_documents(self):
        for invalid in [
            b'{"1":0,"1":0}',
            b'{"1":{"name":"x","name":"y"}}',
            b"\xff\xff",
            b"[" * 3000 + b"]" * 3000,
            b"{}" + b" " * MAX_BYTES,
        ]:
            self.pack.write_bytes(invalid)
            with self.assertRaises(ValueError):
                load_pack(self.pack)
        self.pack.write_bytes(b"{}")
        self.assertEqual(load_pack(self.pack), {})
        with self.assertRaises(ValueError):
            build.build(self.output, world_pack=self.pack)

    def test_canonical_pack_and_save_key(self):
        pack = {**template(12), **template(2)}
        self.pack.write_text(json.dumps(pack), encoding="utf-8")
        first = build.build(self.output, world_pack=self.pack)
        self.pack.write_text(json.dumps(pack, sort_keys=True, indent=2), encoding="utf-8-sig")
        self.assertEqual(list(load_pack(self.pack)), ["2", "12"])
        self.assertEqual(first, build.build(self.output, world_pack=self.pack))
        self.assertRegex(
            self.output.read_text(encoding="utf-8"), re.escape(build.SAVE_KEY) + r'\.[a-f0-9]{12}"'
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
