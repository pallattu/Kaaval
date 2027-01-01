"""Tests for the automatic website download links (NK-1162)."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import build_site  # noqa: E402
import set_site_release as release  # noqa: E402


class SetSiteReleaseTests(unittest.TestCase):
    def test_pages_use_the_given_version_everywhere(self):
        for page in (build_site.page_downloads("9.8.7"), build_site.page_products("9.8.7")):
            self.assertIn("v9.8.7", page)
            self.assertNotIn(build_site.VERSION_TOKEN, page)
        assets = release.linked_assets("9.8.7")
        self.assertIn("Kaaval-9.8.7-macos-arm64.dmg", assets)
        self.assertIn("kaaval-windows-x86_64.zip", assets)

    def test_accepts_a_complete_newer_or_equal_release(self):
        for tag in ("v0.0.9", "v0.0.10", "v1.0.0"):
            version = tag[1:]
            assets = release.linked_assets(version) | {"extra.txt"}
            self.assertEqual(release.check_release(tag, assets, "0.0.9"), version)

    def test_refuses_older_incomplete_or_malformed_releases(self):
        with self.assertRaisesRegex(ValueError, "older"):
            release.check_release("v0.0.9", release.linked_assets("0.0.9"), "0.0.10")
        incomplete = release.linked_assets("0.1.0") - {"kaaval_0.1.0_arm64.deb"}
        with self.assertRaisesRegex(ValueError, "no kaaval_0.1.0_arm64.deb"):
            release.check_release("v0.1.0", incomplete, "0.0.9")
        for tag in ("latest", "v1.0", "v1.0.0-rc1", 'v1.0.0"><script>', "v1.0.0\n", ""):
            with self.assertRaises(ValueError):
                release.check_release(tag, set(), "0.0.9")


if __name__ == "__main__":
    unittest.main()
