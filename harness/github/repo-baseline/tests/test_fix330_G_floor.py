"""3.3.0 fix G (A2 follow-up): codeowners.floor also needs a real owner for each settings file that
grants an exception or decides routing (rollout, suppressions, alert routes, accepted access,
advisory decisions), probed file by file because a later CODEOWNERS line wins."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from repobaseline import config as C  # noqa: E402
from repobaseline import generate as G  # noqa: E402
from repobaseline import selfimprove as SI  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from test_fix330_A2_floor import CO, row, run  # noqa: E402
from test_repo_baseline import base_cfg, codeowners_response  # noqa: E402

ROOT = Path(__file__).resolve().parents[4]


def floor(text, **cfg):
    return row(run(base_cfg(**cfg), lambda r: r.__setitem__(CO, codeowners_response(text))), "codeowners.floor")


class SettingsFilesFloorTests(unittest.TestCase):
    def test_folder_owned_passes_and_names_the_files(self):
        r = floor("/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n" + SI.codeowners_lines("@o/sec"))
        self.assertEqual(r.status, V.PASS, r.detail)
        self.assertIn("suppressions.yml", r.detail)

    def test_each_file_unowned_by_a_later_line_fails_naming_it(self):
        for name in V.SETTINGS_FILES:
            with self.subTest(name=name):
                r = floor(f"/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n/tools/repo-baseline/{name}\n")
                self.assertEqual(r.status, V.FAIL, r.detail)
                self.assertIn(f"tools/repo-baseline/{name}", r.detail)
                r = floor(f"/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n/tools/repo-baseline/{name} @CHANGE-ME-org/x\n")
                self.assertEqual(r.status, V.FAIL, r.detail)

    def test_baseline_file_alone_is_not_enough(self):
        r = floor("/.github/ @o/sec\n/tools/repo-baseline/baseline.toml @o/sec\n")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("tools/repo-baseline/rollout.yml", r.detail)

    def test_settings_path_in_repo_wins(self):
        self.assertEqual(C.settings_dir_in_repo({"config_path_in_repo": "harness/github/repo-baseline/baseline.toml",
                                                 "settings_path_in_repo": "/harness/config/"}), "harness/config")
        self.assertEqual(C.settings_dir_in_repo({"config_path_in_repo": ".harness/baseline.toml"}), ".harness")
        r = floor("/.github/ @o/sec\n/tools/repo-baseline/ @o/sec\n", settings_path_in_repo="cfg")
        self.assertEqual(r.status, V.FAIL)
        self.assertIn("cfg/alert-routes.yml", r.detail)

    def test_generate_owns_the_settings_folder(self):
        text = G.codeowners(base_cfg(settings_path_in_repo="cfg"))
        self.assertIn("/cfg/", text)

    def test_shipped_configs_name_their_settings_folder(self):
        # 3.3.0 final round (R2-I1): the product template points at .harness/; only the harness
        # repo's own baseline names harness/config.
        self.assertEqual(C.settings_dir_in_repo(C.load_config(ROOT / "harness/github/repo-baseline/baseline.toml")),
                         ".harness")
        self.assertEqual(C.settings_dir_in_repo(C.load_config(ROOT / ".harness/baseline.toml")), "harness/config")


if __name__ == "__main__":
    unittest.main()
