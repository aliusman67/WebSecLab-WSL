import unittest

from app import create_app


class AppTestCase(unittest.TestCase):
    def setUp(self):
        self.app = create_app({"TESTING": True, "SECRET_KEY": "test-secret"})
        self.client = self.app.test_client()

    def login(self, username="admin", password="password"):
        return self.client.post("/login", data={"username": username, "password": password})

    def test_public_pages_and_health(self):
        self.assertEqual(self.client.get("/").status_code, 200)
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/health").json["status"], "healthy")

    def test_login_and_dashboard(self):
        response = self.login()
        self.assertEqual(response.status_code, 302)
        dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"OWASP Top 10 modules", dashboard.data)

    def test_default_learner_can_login_and_complete_lab(self):
        response = self.login("student", "student123")
        self.assertEqual(response.status_code, 302)

        with self.client.session_transaction() as learner_session:
            self.assertEqual(learner_session["user"]["role_key"], "learner")
            self.assertEqual(learner_session["completed_modules"], [])

        dashboard = self.client.get("/dashboard")
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"Nora", dashboard.data)
        self.assertNotIn(b'href="/admin"', dashboard.data)

        module = self.client.get("/modules/a01")
        self.assertEqual(module.status_code, 200)
        self.assertIn(b"Mark complete", module.data)

        completed = self.client.post("/modules/a01/complete")
        self.assertEqual(completed.status_code, 200)
        self.assertIn(b"Completed", completed.data)
        with self.client.session_transaction() as learner_session:
            self.assertIn("a01", learner_session["completed_modules"])

    def test_learner_cannot_open_admin_console(self):
        self.login("student", "student123")
        self.assertEqual(self.client.get("/admin").status_code, 403)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)

    def test_htmx_login_error_fragment(self):
        response = self.client.post(
            "/login",
            data={"username": "admin", "password": "wrong"},
            headers={"HX-Request": "true"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"did not match", response.data)

    def test_htmx_default_learner_login_redirects(self):
        response = self.client.post(
            "/login",
            data={"username": "student", "password": "student123"},
            headers={"HX-Request": "true"},
        )
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.headers["HX-Redirect"], "/dashboard")

    def test_old_admin_session_is_upgraded(self):
        with self.client.session_transaction() as old_session:
            old_session["user"] = {
                "username": "admin",
                "name": "Maya Chen",
                "role": "Lab admin",
                "initials": "MC",
            }
        self.assertEqual(self.client.get("/admin").status_code, 200)
        with self.client.session_transaction() as upgraded_session:
            self.assertEqual(upgraded_session["user"]["role_key"], "admin")
            self.assertEqual(upgraded_session["user"]["email"], "admin@owasplab.local")

    def test_module_interactions(self):
        self.login()
        self.assertEqual(self.client.get("/modules/a01").status_code, 200)
        self.assertEqual(self.client.get("/modules/a01/tab/secure-code").status_code, 200)
        self.assertEqual(self.client.get("/modules/a01/hint?level=1").status_code, 200)
        response = self.client.post("/modules/a01/practice", data={"lab_input": "1002"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Vulnerable behavior", response.data)

    def test_mode_admin_and_reset(self):
        self.login()
        response = self.client.post("/mode", data={"mode": "secure"})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Secure", response.data)
        self.assertEqual(self.client.get("/admin/users?q=maya").status_code, 200)
        self.assertEqual(self.client.post("/admin/reset").status_code, 200)

    def test_custom_error_pages(self):
        self.assertEqual(self.client.get("/missing-page").status_code, 404)
        self.assertEqual(self.client.get("/forbidden-demo").status_code, 403)


if __name__ == "__main__":
    unittest.main()
