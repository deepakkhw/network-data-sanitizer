"""The optional access key: paused by default, and complete when it is turned on."""

import asyncio
import contextlib
import importlib.util
import io
import json
import re
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

import app as app_module

ROOT = Path(__file__).resolve().parent.parent
JS = (ROOT / "static" / "app.js").read_text(encoding="utf-8")
KEY = "plum-test-key"
_HAS_FASTAPI = bool(importlib.util.find_spec("fastapi") and importlib.util.find_spec("httpx"))


def ask(path: str, headers: dict, kind: str = "http", key: str = KEY):
    """Send one request through the guard alone. Returns (status, body); 200 means it was let through."""
    sent = []

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"in"})

    async def send(message):
        sent.append(message)

    scope = {"type": kind, "path": path,
             "headers": [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]}
    asyncio.run(app_module.LocalGuard(inner, key)(scope, None, send))
    return (sent[0]["status"], sent[1]["body"]) if sent else (None, b"")


class TestGuard(unittest.TestCase):
    HOST = {"Host": "127.0.0.1:8000"}

    def test_data_needs_the_key(self) -> None:
        for path in ("/info", "/sanitize", "/rehydrate", "/audit", "/wipe", "/staticx", "//", "/anything"):
            with self.subTest(path):
                self.assertEqual(ask(path, self.HOST)[0], 403)
                for wrong in ("", "x", KEY[:-1], KEY + "x", KEY.upper(), "caf\u00e9"):
                    self.assertEqual(ask(path, {**self.HOST, "X-Access-Key": wrong})[0], 403, wrong)
                self.assertEqual(ask(path, {**self.HOST, "X-Access-Key": KEY})[0], 200)

    def test_the_empty_page_loads_without_it(self) -> None:
        for path in ("/", "/static/app.js", "/static/styles.css"):
            self.assertEqual(ask(path, self.HOST)[0], 200)

    def test_the_key_does_not_replace_the_host_and_origin_checks(self) -> None:
        self.assertEqual(ask("/info", {"Host": "evil.example", "X-Access-Key": KEY})[0], 403)
        self.assertEqual(ask("/info", {**self.HOST, "Origin": "https://evil.example", "X-Access-Key": KEY})[0], 403)

    def test_the_refusal_says_what_to_do_and_never_shows_the_key(self) -> None:
        status, body = ask("/info", self.HOST)
        self.assertIn("Open the link", json.loads(body)["detail"])
        self.assertNotIn(KEY.encode(), body)

    def test_websockets_get_nothing(self) -> None:
        self.assertEqual(ask("/info", {**self.HOST, "X-Access-Key": KEY}, kind="websocket"), (None, b""))


class TestPaused(unittest.TestCase):
    HOST = {"Host": "127.0.0.1:8000"}

    def test_it_is_paused(self) -> None:
        self.assertFalse(app_module.REQUIRE_ACCESS_KEY)
        self.assertEqual(app_module.page_address(""), "http://127.0.0.1:8000/")

    def test_no_key_is_needed(self) -> None:
        for headers in (self.HOST, {**self.HOST, "X-Access-Key": "old"}):  # an old link still works
            self.assertEqual(ask("/info", headers, key="")[0], 200)

    def test_other_websites_and_hosts_stay_blocked(self) -> None:
        for path in ("/", "/info", "/sanitize", "/rehydrate", "/audit", "/wipe"):
            for headers in ({}, {"Host": "evil.example"}, {"Host": "192.168.1.5:8000"}, {**self.HOST, "Origin": "https://evil.example"},
                            {**self.HOST, "Origin": "null"}):
                with self.subTest(path=path, headers=headers):
                    self.assertEqual(ask(path, headers, key="")[0], 403)
        self.assertEqual(ask("/info", self.HOST, kind="websocket", key=""), (None, b""))


class TestKeyIsPrivate(unittest.TestCase):
    def test_each_start_makes_a_new_long_key(self) -> None:
        keys = {app_module.new_access_key() for _ in range(50)}
        self.assertEqual(len(keys), 50)
        self.assertTrue(all(len(k) >= 40 for k in keys))

    def test_the_window_shows_the_link_and_the_server_gets_the_same_key(self) -> None:
        started = {}
        fake_app = types.SimpleNamespace(state=types.SimpleNamespace(access_key=KEY))
        fake_uvicorn = types.SimpleNamespace(run=lambda app, **kw: started.update(kw, app=app))
        out = io.StringIO()
        with mock.patch.object(app_module, "create_app", return_value=fake_app), \
                mock.patch.dict(sys.modules, {"uvicorn": fake_uvicorn}), contextlib.redirect_stdout(out):
            app_module.run_server()
        self.assertIn(f"http://127.0.0.1:8000/#key={KEY}", out.getvalue())
        self.assertEqual((started["app"], started["host"]), (fake_app, "127.0.0.1"))

    def test_the_window_shows_a_plain_link_while_paused(self) -> None:
        started = {}
        fake_app = types.SimpleNamespace(state=types.SimpleNamespace(access_key=""))
        fake_uvicorn = types.SimpleNamespace(run=lambda app, **kw: started.update(kw))
        out = io.StringIO()
        with mock.patch.object(app_module, "create_app", return_value=fake_app), \
                mock.patch.dict(sys.modules, {"uvicorn": fake_uvicorn}), contextlib.redirect_stdout(out):
            app_module.run_server()
        self.assertIn("http://127.0.0.1:8000/\n", out.getvalue())
        self.assertNotIn("key", out.getvalue())
        self.assertEqual(started["host"], "127.0.0.1")

    def test_the_page_sends_it_only_as_a_header(self) -> None:
        self.assertEqual(re.findall(r"\bfetch\((.*?)[,)]", JS), ["path"])  # every call goes through callApp
        self.assertEqual(JS.count("accessKey"), 2)  # read once, used once
        self.assertIn('"X-Access-Key": accessKey', JS)


@unittest.skipUnless(_HAS_FASTAPI, "fastapi and httpx not installed in this environment")
class TestRealRoutes(unittest.TestCase):
    def test_every_route_answers_while_paused(self) -> None:
        from fastapi.testclient import TestClient

        client = TestClient(app_module.create_app(), base_url="http://127.0.0.1:8000")
        self.assertEqual(client.get("/info").status_code, 200)
        self.assertEqual(client.post("/wipe").status_code, 200)
        self.assertEqual(client.post("/wipe", headers={"Origin": "https://evil.example"}).status_code, 403)

    @mock.patch.object(app_module, "REQUIRE_ACCESS_KEY", True)
    def test_every_route_but_the_page_is_closed_without_the_key(self) -> None:
        from fastapi.testclient import TestClient

        application = app_module.create_app()
        client = TestClient(application, base_url="http://127.0.0.1:8000")
        self.assertEqual(client.get("/").status_code, 200)
        self.assertEqual(client.get("/static/app.js").status_code, 200)
        closed = [("GET", "/info"), ("GET", "/audit"), ("POST", "/audit"), ("POST", "/sanitize"), ("POST", "/rehydrate"), ("POST", "/wipe")]
        listed = {(m, r.path) for r in application.routes for m in getattr(r, "methods", None) or () if m in ("GET", "POST")}
        self.assertEqual(listed - {("GET", "/")}, set(closed))
        for method, path in closed:
            self.assertEqual(client.request(method, path).status_code, 403, path)
        good = {"X-Access-Key": application.state.access_key}
        self.assertEqual(client.get("/info", headers=good).status_code, 200)

    @mock.patch.object(app_module, "REQUIRE_ACCESS_KEY", True)
    def test_two_starts_have_different_keys(self) -> None:
        self.assertNotEqual(app_module.create_app().state.access_key, app_module.create_app().state.access_key)


if __name__ == "__main__":
    unittest.main()
