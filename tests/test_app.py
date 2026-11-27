import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from app import create_app


class AccountFlowTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "test.db")
        self.app = create_app({"TESTING": True, "DATABASE": self.database})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def post(self, path, data):
        page = self.client.get(path).get_data(as_text=True)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page)[1]
        return self.client.post(path, data={**data, "csrf_token": token})

    def register(self, **changes):
        data = {"name": "Mahasiswa Demo", "email": "demo@example.com",
                "password": "BelajarDocker123!", "confirm_password": "BelajarDocker123!"}
        return self.post("/daftar", {**data, **changes})

    def test_account_lifecycle_and_persistence(self):
        self.assertEqual(self.client.get("/beranda").status_code, 302)
        self.assertEqual(self.register().status_code, 302)
        with closing(sqlite3.connect(self.database)) as db:
            stored = db.execute("SELECT password_hash FROM users").fetchone()[0]
        self.assertNotIn("BelajarDocker123!", stored)
        # A new app instance uses the same database, like recreating a container.
        self.app = create_app({"TESTING": True, "DATABASE": self.database})
        self.client = self.app.test_client()
        self.assertEqual(self.post("/masuk", {"email": "DEMO@example.com", "password": "salah"}).status_code, 401)
        self.assertEqual(self.post("/masuk", {"email": "DEMO@example.com", "password": "BelajarDocker123!"}).status_code, 302)
        page = self.client.get("/beranda")
        self.assertEqual(page.status_code, 200)
        self.assertIn("Mahasiswa Demo", page.get_data(as_text=True))
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))[1]
        self.assertEqual(self.client.post("/keluar", data={"csrf_token": token}).status_code, 302)
        self.assertEqual(self.client.get("/beranda").status_code, 302)

    def test_validation_and_duplicate_email(self):
        self.assertEqual(self.register(password="123", confirm_password="123").status_code, 400)
        self.assertEqual(self.register(email="bukan-email").status_code, 400)
        self.assertEqual(self.register(confirm_password="beda").status_code, 400)
        self.assertEqual(self.register().status_code, 302)
        self.assertEqual(self.register(email="DEMO@example.com").status_code, 400)

    def test_csrf_and_protected_logout(self):
        self.assertEqual(self.client.post("/daftar", data={}).status_code, 400)
        self.assertEqual(self.client.get("/keluar").status_code, 405)
        self.assertEqual(self.client.post("/keluar", data={"csrf_token": "palsu"}).status_code, 400)
        self.assertEqual(self.client.post("/keluar", data={"csrf_token": "tidak-valid-✓"}).status_code, 400)

    def test_health_and_html_escaping(self):
        self.assertEqual(self.client.get("/health").json["status"], "ok")
        self.register(name="<script>alert(1)</script>")
        self.post("/masuk", {"email": "demo@example.com", "password": "BelajarDocker123!"})
        page = self.client.get("/beranda")
        self.assertNotIn("<script>alert(1)</script>", page.get_data(as_text=True))
        self.assertIn("&lt;script&gt;", page.get_data(as_text=True))
        self.assertEqual(page.headers["Cache-Control"], "no-store")


if __name__ == "__main__":
    unittest.main()
