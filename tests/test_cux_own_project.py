import hashlib
import http.client
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from urllib.parse import parse_qsl, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cux-v3" / "tools"))
import cux_own_project as own
import cux_project_cli as cli
import cux_routine_client as core


THREAD = "00000000-0000-0000-0000-000000000001"
PROJECT = "00000000-0000-0000-0000-000000000002"
SECRET = "a" * 43


def identity(profile="author", grant=None, previous=None):
    return core.AssignmentIdentity(
        project_id="1" * 32, native_project_id=PROJECT, thread_id=THREAD,
        device_id="device", direction_id="2" * 32, principal_user_id="3" * 32,
        token_id=("4" if profile == "reader" else "5") * 32, profile=profile,
        created_epoch=1700000000, api_only=grant is not None or previous is not None,
        courier_continuity=grant is None and previous is None, previous_known=True,
        previous=previous, issuer_grant_id=grant)


def context(item):
    keys = ("native_project_id", "thread_id", "device_id", "direction_id", "token_id",
            "created_epoch", "api_only", "courier_continuity")
    binding = {key: getattr(item, key) for key in keys}
    binding.update(current=1, confirmed=1)
    result = dict(project_id=item.project_id, author_thread=item.thread_id,
                  profile=item.profile, native_binding=binding, routing=dict(host_id=item.device_id))
    if item.issuer_grant_id:
        binding["issuer_grant_id"] = result["issuer_grant_id"] = item.issuer_grant_id
    return result


class OwnProjectTests(unittest.TestCase):
    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_primary_named_routine_legacy_profiles(self):
        for profile in ("reader", "author", "coordinator", "designer", "security"):
            for kind in ("primary", "named", "routine", "legacy"):
                with self.subTest(profile=profile, kind=kind):
                    item = identity(profile)
                    store = Mock()
                    store.read.return_value = SECRET.encode()
                    proof = hashlib.sha256(SECRET.encode()).hexdigest() if kind != "legacy" else None
                    with patch.object(core.handoff, "_current_thread_id", return_value=THREAD), \
                         patch.object(own.evidence, "resolve_source", return_value=(store, proof, proof)) as resolve, \
                         patch.object(own._OwnTransport, "_request", return_value=(200, context(item))), \
                         patch.object(own._OwnTransport, "route", return_value=(200, {"ok": True}, True)) as route:
                        client = own.OwnProjectClient(item, item.direction_id, kind=kind)
                        self.assertEqual(client.request("GET", "/api/project"), {"ok": True})
                        self.assertEqual(resolve.call_args.kwargs["kind"], kind)
                        self.assertEqual(resolve.call_count, 3)
                        route.assert_called_once_with("GET", "/api/project", profile, None)

    def test_named_grant_context_has_no_extra_required_fields(self):
        for profile in ("reader", "author", "coordinator", "designer", "security"):
            item = identity(profile, grant="6" * 32)
            core.compare_project_context(context(item), item)
            wrong = context(item)
            wrong["native_binding"]["device_id"] = "other"
            with self.assertRaises(core.RoutineError):
                core.compare_project_context(wrong, item)

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_v7_explicit_role_and_prior_slot(self):
        previous = core.PreviousAssignment("00000000-0000-0000-0000-000000000003",
                                           "00000000-0000-0000-0000-000000000004",
                                           "device", "7" * 32)
        reader = identity("reader", previous=previous)
        author = identity("author", previous=core.PreviousAssignment(
            previous.id, previous.predecessor_thread, "device", "8" * 32))
        pair = core.OrdinaryRoles(reader, author)
        doc = {"targets": {role: {"project_token_hash": hashlib.sha256(SECRET.encode()).hexdigest()}
                           for role in ("reader", "author")}}
        for item in (reader, author):
            with self.subTest(role=item.profile):
                storage = Mock()
                storage.read.return_value = SECRET.encode()
                with patch.object(core.handoff, "_current_thread_id", return_value=THREAD), \
                     patch.object(core, "_accepted_roles", return_value=({"proof": {}, "receipt_sha256": "9" * 64}, doc)), \
                     patch.object(core, "_role_path", return_value=Path("slot")) as path, \
                     patch.object(core, "ProtectedStorage", return_value=storage) as slot, \
                     patch.object(core, "_role_project", return_value="9" * 64):
                    own.OwnProjectClient(item, item.direction_id, kind="v7", roles=pair)
                    path.assert_called_once_with(THREAD, previous.id, item.profile)
                    slot.assert_called_once_with(item, "recipient", operation=previous.id, path=Path("slot"))
        with patch.object(core.handoff, "_current_thread_id", return_value=THREAD):
            with self.assertRaises(own.OwnProjectError):
                own.OwnProjectClient(identity("security"), "2" * 32, kind="v7", roles=pair)

    def test_refusal_and_unknown_write_are_never_retried(self):
        client = object.__new__(own.OwnProjectClient)
        client._identity = identity()
        client._transport = Mock()
        with patch.object(client, "_verify"):
            client._transport.route.return_value = (None, None, False)
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
            client._transport.route.assert_called_once()
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
            client._transport.route.assert_called_once()
            client._transport.route.reset_mock()
            with self.assertRaises(own.OwnProjectError):
                client.request("POST", "https://example.invalid", {})
            client._transport.route.assert_not_called()
            client._identity = identity("reader")
            with self.assertRaises(own.OwnProjectError):
                client.request("POST", "/api/records", {})
            client._transport.route.assert_not_called()

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_incomplete_chunked_write_is_uncertain_and_cli_reports_it(self):
        transport = own._OwnTransport("project", SECRET)
        response = Mock(status=200)
        response.read.side_effect = http.client.IncompleteRead(b"partial")
        opener = MagicMock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        transport._opener = opener
        client = object.__new__(own.OwnProjectClient)
        client._identity = identity()
        client._transport = transport
        with patch.object(client, "_verify"):
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
            self.assertTrue(client._write_uncertain)
            with self.assertRaises(own.WriteUncertain):
                client.request("POST", "/api/records", {"title": "test"})
        self.assertEqual(opener.open.call_count, 1)

        client._write_uncertain = False
        document = {"action": "post", "path": "/api/records", "body": {"title": "test"},
                    "binding": {"identity": {}, "direction": "direction", "kind": "legacy"}}
        with patch.object(client, "_verify"), patch.object(cli, "_identity", return_value=identity()), \
             patch.object(own, "OwnProjectClient", return_value=client), \
             patch.object(sys, "argv", ["cux_project_cli.py"]), \
             patch.object(sys, "stdin", io.StringIO(json.dumps(document))), \
             patch.object(sys, "stdout", new_callable=io.StringIO) as output:
            self.assertEqual(cli.main(), 3)
            self.assertIn("write outcome unknown", output.getvalue())
        self.assertEqual(opener.open.call_count, 2)

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_transport_does_not_return_echo_or_follow_redirects(self):
        transport = own._OwnTransport("project", SECRET)
        response = Mock(status=200)
        response.read.return_value = json.dumps({"nested": [SECRET]}).encode()
        opener = MagicMock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        transport._opener = opener
        self.assertEqual(transport.route("GET", "/api/project", "author"), (200, None, False))
        request = opener.open.call_args.args[0]
        self.assertEqual(request.full_url, core._ORIGIN + "/api/project")
        with self.assertRaises(own.OwnProjectError):
            transport.route("POST", "/api/records", "author", {"text": SECRET})
        self.assertEqual(opener.open.call_count, 1)

    def test_wrong_actor_context_and_cli_extra_fields_refused(self):
        with patch.object(core.handoff, "_current_thread_id", return_value="other"):
            with self.assertRaises(own.OwnProjectError):
                own.OwnProjectClient(identity(), "2" * 32, kind="primary")
        with self.assertRaises(ValueError):
            cli.execute({"action": "get", "path": "/api/project", "binding": {}, "headers": {}})

    @patch.object(core, "_ORIGIN", "https://example.invalid")
    def test_exact_intake_search_transport_and_refusals(self):
        transport = own._OwnTransport("project", SECRET)
        response = Mock(status=200)
        response.read.return_value = b'{"ok":true}'
        opener = MagicMock()
        opener.open.return_value.__enter__ = Mock(return_value=response)
        opener.open.return_value.__exit__ = Mock(return_value=False)
        transport._opener = opener
        client = object.__new__(own.OwnProjectClient)
        client._identity = identity("reader")
        client._transport = transport
        q = "  Тема & q=другая #1 + %2F  "
        path = "/api/project/intake"
        with patch.object(client, "_verify") as verify:
            self.assertEqual(client.request("GET", path, q=q), {"ok": True})
            request = opener.open.call_args.args[0]
            url = urlsplit(request.full_url)
            self.assertEqual((url.scheme, url.netloc, url.path, url.fragment),
                             ("https", "example.invalid", path, ""))
            self.assertEqual(parse_qsl(url.query, strict_parsing=True), [("q", q)])
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.data)
            verify.reset_mock()
            opener.reset_mock()
            for method, target, value in (("GET", path, None), ("GET", path, ""),
                                          ("GET", path, "\ud800"), ("GET", path, "x\ny"),
                                          ("POST", path, q), ("GET", "/api/project", q),
                                          ("GET", path + "?q=x", q), ("GET", path + "#x", q)):
                with self.subTest(method=method, target=target, value=repr(value)):
                    with self.assertRaises(own.OwnProjectError):
                        client.request(method, target, q=value)
                    with self.assertRaises(own.OwnProjectError):
                        transport.route(method, target, "reader", q=value)
            with self.assertRaises(own.OwnProjectError):
                client.request("GET", path)
            verify.assert_not_called()
            with self.assertRaises(own.OwnProjectError):
                transport.route("GET", path, "reader", q="prefix " + SECRET)
            opener.open.assert_not_called()

    def test_cli_exact_search_and_duplicate_fields(self):
        binding = {"identity": {}, "direction": "direction", "kind": "legacy"}
        document = {"action": "get", "path": "/api/project/intake", "binding": binding, "q": "Тема & 1"}
        with patch.object(cli, "_identity", return_value=identity()), \
             patch.object(own, "OwnProjectClient") as client:
            cli.execute(document)
            client.return_value.request.assert_called_once_with("GET", document["path"], None, q=document["q"])
            client.reset_mock()
            for changes in ({"q": None}, {"q": ""}, {"q": 1}, {"action": "post"},
                            {"path": "/api/project"}, {"path": "/api/project/intake?q=x"},
                            {"query": {"q": "x"}}):
                with self.subTest(changes=changes), self.assertRaises(ValueError):
                    cli.execute(dict(document, **changes))
            missing = dict(document)
            del missing["q"]
            with self.assertRaises(ValueError):
                cli.execute(missing)
            client.assert_not_called()
        with patch.object(sys, "argv", ["cux_project_cli.py"]), \
             patch.object(sys, "stdin", io.StringIO('{"q":"one","q":"two"}')), \
             patch.object(sys, "stdout", new_callable=io.StringIO):
            self.assertEqual(cli.main(), 1)

    def test_redacted_origin_is_refused_without_network(self):
        with patch.object(core, "_ORIGIN", "https://dev.<PRIVATE_DOMAIN>"), \
             patch.object(core, "build_opener") as build_opener:
            with self.assertRaises(own.OwnProjectError):
                own._OwnTransport("project", SECRET)
            build_opener.assert_not_called()


if __name__ == "__main__":
    unittest.main()
