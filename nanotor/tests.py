"""Django test suite: pages, tools, CTF, auth & admin."""

import io

from django.contrib.auth.models import User
from django.test import Client, TestCase
from PIL import Image

from core import registry
from core import crypto as cr
from core import osint as osi
from nanotor.models import ActivityLog

# Tools that run fully locally (deterministic) and their POST params.
LOCAL_TOOL_POSTS = {
    "password-generator": {"length": "16", "count": "3", "upper": "on", "digits": "on"},
    "password-checker": {"password": "S3cure@Pass!"},
    "breach-check": {"password": "correcthorsebatterystaple2026"},
    "hash-generator": {"text": "hello", "algo": "sha256"},
    "hash-generator": {"text": "hello", "algo": "bcrypt"},
    "hash-identifier": {"hash": "5d41402abc4b2a76b9719d911017c592"},
    "hash-cracker": {"hash": "0d107d09f5bbe40cade3de5c71e9e9b7", "algorithm": "md5"},
    "caesar-cipher": {"text": "hello", "shift": "3", "direction": "encrypt"},
    "vigenere-cipher": {"text": "hello", "key": "SHIELD", "direction": "encrypt"},
    "aes-encrypt": {"plaintext": "secret", "password": "pw"},
    "base64-tool": {"text": "hello", "direction": "encode"},
    "hex-tool": {"text": "hello", "direction": "encode"},
    "binary-tool": {"text": "hi", "direction": "encode"},
    "url-tool": {"text": "hello world", "direction": "encode"},
    "morse-tool": {"text": "sos", "direction": "encode"},
    "dns-lookup": {"domain": "example.com"},
    "ip-lookup": {"query": "8.8.8.8"},
    "live-location-trace": {"query": "8.8.8.8"},
    "my-ip": {},
}

CTF_FLAGS = {
    "decode-the-flag": "flag{nanotor2026}",
    "caesars-secret": "flag{cryptography}",
    "binary-brains": "flag{binarymaster}",
    "hash-cracker": "flag{letmein}",
    "vigeneres-vault": "flag{cyberdefender}",
    "hidden-source": "flag{viewsource}",
}


class PageTests(TestCase):
    def setUp(self):
        self.client = Client()

    def test_public_pages(self):
        paths = [
            "/", "/tools/", "/learn/", "/glossary/", "/ctf/", "/about/",
            "/ctf/lab/hidden-source/", "/terms/", "/privacy/",
            "/learn/intro/", "/learn/intro/what-is-cybersecurity/",
        ]
        for path in paths:
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_tool_pages(self):
        for t in registry.TOOLS:
            resp = self.client.get(f"/tool/{t['id']}/")
            self.assertEqual(resp.status_code, 200, t["id"])

    def test_404(self):
        self.assertEqual(self.client.get("/nope/").status_code, 404)

    def test_stats_api(self):
        resp = self.client.get("/api/stats")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["app"], "NanoTor Lab")
        self.assertGreaterEqual(resp.json()["tools"], 30)


class ToolPostTests(TestCase):
    def setUp(self):
        self.client = Client()

    def test_local_tools_return_results(self):
        for tid, data in LOCAL_TOOL_POSTS.items():
            with self.subTest(tool=tid):
                resp = self.client.post(f"/tool/{tid}/", data)
                self.assertEqual(resp.status_code, 200)
                self.assertNotIn("⚠ Error".encode("utf-8"), resp.content)

    def test_metadata_extractor_with_image(self):
        img = Image.new("RGB", (64, 64), (73, 109, 137))
        buf = io.BytesIO()
        img.save(buf, format="JPEG")
        buf.seek(0)
        resp = self.client.post(
            "/tool/metadata-extractor/",
            {"file": (buf, "t.jpg")},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("⚠ Error".encode("utf-8"), resp.content)

    def test_aes_round_trip(self):
        enc = cr.aes_encrypt("roundtrip", "pw")
        dec = cr.aes_decrypt(enc["combined"], "pw")
        self.assertEqual(dec["plaintext"], "roundtrip")

    def test_exif_gps(self):
        res = osi.extract_metadata(b"not-an-image", "x.jpg")
        self.assertIn("error", res)


class CftTests(TestCase):
    def setUp(self):
        self.client = Client()

    def test_correct_flags(self):
        for cid, flag in CTF_FLAGS.items():
            with self.subTest(ctf=cid):
                resp = self.client.post(
                    "/api/ctf/verify",
                    data=f'{{"challenge_id": "{cid}", "flag": "{flag}"}}',
                    content_type="application/json",
                )
                self.assertEqual(resp.status_code, 200)
                self.assertTrue(resp.json()["correct"])

    def test_wrong_flag(self):
        resp = self.client.post(
            "/api/ctf/verify",
            data='{"challenge_id": "decode-the-flag", "flag": "flag{wrong}"}',
            content_type="application/json",
        )
        self.assertEqual(resp.json()["correct"], False)

    def test_unknown_challenge(self):
        resp = self.client.post(
            "/api/ctf/verify",
            data='{"challenge_id": "nope", "flag": "x"}',
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 404)


class AuthTests(TestCase):
    def setUp(self):
        self.client = Client()
        self.admin = User.objects.create_superuser("admin", "a@b.c", "adminpass")

    def test_register_and_login(self):
        resp = self.client.post(
            "/register/",
            {"username": "tester", "password": "secret123", "confirm": "secret123"},
        )
        self.assertEqual(resp.status_code, 302)
        self.assertFalse(
            self.client.get("/").content.__contains__(b"Admin Panel"),
            "normal user should not see admin link",
        )
        self.client.logout()

        resp = self.client.post("/login/", {"username": "tester", "password": "wrong"})
        self.assertContains(resp, "Invalid username or password")

        resp = self.client.post("/login/", {"username": "tester", "password": "secret123"})
        self.assertEqual(resp.status_code, 302)

    def test_duplicate_username(self):
        self.client.post(
            "/register/",
            {"username": "tester", "password": "secret123", "confirm": "secret123"},
        )
        self.client.logout()
        resp = self.client.post(
            "/register/",
            {"username": "tester", "password": "secret123", "confirm": "secret123"},
        )
        self.assertContains(resp, "already taken")

    def test_admin_requires_staff(self):
        self.client.post("/login/", {"username": "admin", "password": "adminpass"})
        self.assertEqual(self.client.get("/admin/").status_code, 200)

        User.objects.create_user("norm", password="pw12345")
        self.client.post("/login/", {"username": "norm", "password": "pw12345"})
        resp = self.client.get("/admin/")
        # non-staff users are bounced to the admin login page
        self.assertIn(resp.status_code, (302, 403))
        self.assertTrue(resp.status_code == 403 or "/admin/login/" in resp.get("Location", ""))

    def test_activity_logged(self):
        self.client.post("/login/", {"username": "admin", "password": "wrong"})
        self.client.post("/login/", {"username": "admin", "password": "adminpass"})
        self.client.get("/logout/")
        actions = set(ActivityLog.objects.values_list("action", flat=True))
        self.assertIn("login_failed", actions)
        self.assertIn("login", actions)
        self.assertIn("logout", actions)
