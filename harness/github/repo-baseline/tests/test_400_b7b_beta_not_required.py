"""4.0.0-beta.7 (the beta group): "Beta checks (beta)" is never a required check.

verify: ruleset.branch.beta_not_required fails a branch or review ruleset that requires any context holding the
name ("Beta checks / Beta checks (beta)" in a product repo). The floor refuses it in baseline.toml, and the
payloads never add it. No network: gh is never called.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from repobaseline import config as C  # noqa: E402
from repobaseline import payloads as P  # noqa: E402
from repobaseline import verify as V  # noqa: E402
from test_repo_baseline import FakeRunner, base_cfg, compliant_routes, ctx  # noqa: E402

PRODUCT_CONTEXT = "Beta checks / Beta checks (beta)"


def _require(ruleset: dict, context: str) -> None:
    for rule in ruleset["rules"]:
        if rule["type"] == "required_status_checks":
            rule["parameters"]["required_status_checks"].append({"context": context, "integration_id": 15368})
            return
    ruleset["rules"].append({"type": "required_status_checks", "parameters": {
        "strict_required_status_checks_policy": False,
        "required_status_checks": [{"context": context, "integration_id": 15368}]}})


class BetaNotRequiredTests(unittest.TestCase):
    def cfg(self):
        return base_cfg(tier="ghas", plan="enterprise")

    def test_a_compliant_repo_passes_the_row(self):
        cfg = self.cfg()
        rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(compliant_routes(cfg)))
        row = next(r for r in rows if r.id == "ruleset.branch.beta_not_required")
        self.assertEqual(row.status, V.PASS)

    def test_a_ruleset_that_requires_the_beta_check_fails(self):
        cfg = self.cfg()
        for ruleset_id, context in (("1", PRODUCT_CONTEXT), ("1", "beta checks (BETA)"), ("4", "Beta checks (beta)")):
            routes = compliant_routes(cfg)
            _require(routes[f"repos/o/r/rulesets/{ruleset_id}"].data, context)
            rows, _ = V.run_verify(cfg, "o", "r", FakeRunner(routes))
            row = next(r for r in rows if r.id == "ruleset.branch.beta_not_required")
            self.assertEqual(row.status, V.FAIL, (ruleset_id, context))
            self.assertIn(context, row.detail)

    def test_the_floor_refuses_it_in_baseline_toml(self):
        cfg = self.cfg()
        self.assertEqual([e for e in C.floor_problems(cfg) if "beta" in e.lower()], [])
        cfg["branch_ruleset"]["required_status_checks"] = [*cfg["branch_ruleset"]["required_status_checks"], PRODUCT_CONTEXT]
        self.assertTrue(any("never required" in e for e in C.floor_problems(cfg)))

    def test_the_payloads_never_require_it(self):
        cfg = self.cfg()
        c = ctx(plan="enterprise", tier="ghas")
        c.integrity_ready = {check: True for check, _wf, _n in C.integrity_checks(cfg)}
        for payload in (P.branch_ruleset_payload(cfg, c), P.review_ruleset_payload(cfg, c)):
            contexts = [x.get("context") for r in payload["rules"] if r["type"] == "required_status_checks"
                        for x in r["parameters"]["required_status_checks"]]
            self.assertEqual(C.requires_beta(contexts), [])


if __name__ == "__main__":
    unittest.main()
