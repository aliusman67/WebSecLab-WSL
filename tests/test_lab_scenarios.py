import unittest

from app import create_app
from app.data import MODULES
from app.lab_engine import get_exercise


class LabScenarioTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True, "SECRET_KEY": "scenario-test-secret"})
        self.client = self.app.test_client()
        self.client.post("/login", data={"username": "student", "password": "student123"})

    def run_boundary(self, module, difficulty, mode):
        exercise = get_exercise(module["id"], difficulty)
        self.client.post("/mode", data={"mode": mode})
        self.client.post(
            f"/modules/{module['id']}/practice/reset",
            data={"difficulty": difficulty},
        )

        if module["id"] == "a06":
            self.client.post(
                f"/modules/{module['id']}/practice",
                data={"difficulty": difficulty, "lab_input": exercise["quick_inputs"][0]},
            )

        return self.client.post(
            f"/modules/{module['id']}/practice",
            data={"difficulty": difficulty, "lab_input": exercise["solution_input"]},
        )

    def test_every_module_and_difficulty_exposes_only_in_vulnerable_mode(self):
        for module in MODULES:
            for difficulty in ("low", "medium", "high"):
                with self.subTest(module=module["id"], difficulty=difficulty, mode="vulnerable"):
                    response = self.run_boundary(module, difficulty, "vulnerable")
                    self.assertEqual(response.status_code, 200)
                    self.assertIn(b"synthetic data exposed", response.data)
                    self.assertIn(b"Observed impact", response.data)

                with self.subTest(module=module["id"], difficulty=difficulty, mode="secure"):
                    response = self.run_boundary(module, difficulty, "secure")
                    self.assertEqual(response.status_code, 200)
                    self.assertIn(b"Control held", response.data)
                    self.assertNotIn(b"Observed impact", response.data)

    def test_difficulty_changes_briefing_and_visible_inputs(self):
        low = self.client.get("/modules/a01/tab/practice?difficulty=low")
        high = self.client.get("/modules/a01/tab/practice?difficulty=high")

        self.assertIn(b"Guided investigation", low.data)
        self.assertIn(b"INV-2026-1042", low.data)
        self.assertIn(b"Independent investigation", high.data)
        self.assertIn(b"01JLAB7ACME41", high.data)
        self.assertNotIn(b"01JLAB7NUSA42", high.data)
        self.assertIn(b'name="difficulty" value="high"', high.data)

    def test_every_module_tab_renders_for_each_difficulty(self):
        tabs = ("overview", "practice", "payloads", "hints", "secure-code", "remediation", "solution")
        for module in MODULES:
            for difficulty in ("low", "medium", "high"):
                for tab in tabs:
                    with self.subTest(module=module["id"], difficulty=difficulty, tab=tab):
                        response = self.client.get(
                            f"/modules/{module['id']}/tab/{tab}?difficulty={difficulty}"
                        )
                        self.assertEqual(response.status_code, 200)

    def test_coupon_scenario_is_stateful_and_can_be_reset(self):
        first = self.client.post(
            "/modules/a06/practice",
            data={"difficulty": "low", "lab_input": "LAB10"},
        )
        second = self.client.post(
            "/modules/a06/practice",
            data={"difficulty": "low", "lab_input": "LAB10"},
        )
        self.assertIn(b"First state transition accepted", first.data)
        self.assertIn(b"synthetic data exposed", second.data)

        self.client.post("/modules/a06/practice/reset", data={"difficulty": "low"})
        after_reset = self.client.post(
            "/modules/a06/practice",
            data={"difficulty": "low", "lab_input": "LAB10"},
        )
        self.assertIn(b"First state transition accepted", after_reset.data)

    def test_invalid_difficulty_falls_back_and_input_is_bounded(self):
        response = self.client.get("/modules/a01/tab/practice?difficulty=impossible")
        self.assertIn(b'name="difficulty" value="low"', response.data)

        oversized = self.client.post(
            "/modules/a01/practice",
            data={"difficulty": "low", "lab_input": "A" * 2001},
        )
        self.assertIn(b"413 Content Too Large", oversized.data)


if __name__ == "__main__":
    unittest.main()
