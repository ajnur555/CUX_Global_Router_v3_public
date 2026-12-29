import contextlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import unittest
import uuid
from unittest.mock import patch

import test_cux_artifacts_migration as migration_tests
import test_cux_handoff as handoff_tests
import test_cux_handoff_store as handoff_store_tests

import cux_artifacts_binding as binding
import cux_artifacts_migration as migration
import cux_artifacts_project as project
import cux_artifacts_telemetry as telemetry
import cux_handoff as handoff
import cux_handoff_machine as machine
import cux_handoff_runtime as runtime
import cux_handoff_store as store


class HandoffRuntimeTests(unittest.TestCase):
    setUp = handoff_store_tests.HandoffStoreTests.setUp
    owner = migration_tests.MigrationTests.owner

    def test_handler_waits_for_project_writer_before_reading_pair(self):
        source = self._attest_handoff()
        (self.base / "codex" / "config.toml").write_text(
            'model = "gpt-6.3-astra"\nmodel_reasoning_effort = "xhigh"\n', encoding="utf-8")
        request = handoff_tests.prepare_request(source_thread_id=source, project_id=self.ctx.project_id)
        attempting, reading = threading.Event(), threading.Event()
        results, errors = [], []
        original_lock, original_read = project._lock_descriptor, runtime._read_receipt

        def lock(descriptor):
            if threading.current_thread() is not threading.main_thread():
                attempting.set()
            return original_lock(descriptor)

        def read(*args, **kwargs):
            reading.set()
            return original_read(*args, **kwargs)

        def run():
            try:
                results.append(handoff.handle(request))
            except Exception as exc:
                errors.append(exc)

        with patch.object(project, "_lock_descriptor", side_effect=lock), \
                patch.object(runtime, "_read_receipt", side_effect=read):
            thread = threading.Thread(target=run)
            try:
                with migration.handoff_writers(self.ctx, "handoffs/" + handoff_tests.SUCCESSOR):
                    thread.start()
                    self.assertTrue(attempting.wait(5))
                    self.assertFalse(reading.wait(0.1))
            finally:
                if thread.ident is not None:
                    thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertTrue(reading.is_set())
        self.assertEqual(results[0]["status"], "prepared")

    def _attest_handoff(self):
        ctx = project.resolve_project_context()
        source = ctx.thread_id
        self.owner("handoffs", source)
        migration.attest_unit(ctx, "handoffs/" + source, {
            "kind": "new",
            "evidence_ref": "isolated-test",
            "revision": "new",
            "members": {name: None for name in store.MEMBERS},
        })
        return source

    def _prepare(self):
        source = self._attest_handoff()
        (self.base / "codex" / "config.toml").write_text(
            'model = "gpt-6.3-astra"\nmodel_reasoning_effort = "xhigh"\n', encoding="utf-8"
        )
        request = handoff_tests.prepare_request(
            source_thread_id=source,
            project_id=self.ctx.project_id,
        )
        result = handoff.handle(request)
        self.assertEqual(result["status"], "prepared")
        return source, result

    @staticmethod
    def _cli(request):
        stderr = io.StringIO()
        with patch.object(telemetry, "observe"), patch.object(telemetry, "observe_failure"):
            with contextlib.redirect_stderr(stderr):
                code = telemetry.handoff_main(
                    ["--stdin"], lambda _args: request, handoff.handle, handoff.HandoffError
                )
        return code, stderr.getvalue()

    def test_request_project_mismatch_stops_before_project_storage(self):
        source = self.ctx.thread_id
        request = handoff_tests.prepare_request(
            source_thread_id=source,
            project_id="different-project",
        )
        with patch.object(project, "project_lock") as project_lock, \
                patch.object(migration, "read_unit") as read_unit:
            code, stderr = self._cli(request)
        self.assertEqual(code, 2)
        self.assertIn("request project does not match the current project", stderr)
        project_lock.assert_not_called()
        read_unit.assert_not_called()
        self.assertFalse((self.ctx.project_root / ".cux" / "handoffs").exists())

    def test_receipt_source_and_project_mismatch_stop_before_pair_read(self):
        source, _ = self._prepare()
        baseline = store.read_pair(source)
        pair = baseline

        for field, value, message in (
            ("source_thread_id", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
             "handoff receipt source does not match"),
            ("project_id", "different-project",
             "handoff receipt project does not match"),
        ):
            with self.subTest(field=field):
                receipt = json.loads(pair[store.RECEIPT].decode("utf-8"))
                receipt[field] = value
                updated = dict(pair)
                updated[store.RECEIPT] = (
                    json.dumps(receipt, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
                ).encode("utf-8")
                store.write_pair(source, updated, expected=pair)

                with patch.object(migration, "read_unit") as read_unit:
                    with self.assertRaisesRegex(handoff.HandoffError, message):
                        handoff.handle({"action": "status", "source_thread_id": source})
                    read_unit.assert_not_called()

                self.assertEqual(store.read_pair(source), updated)
                store.write_pair(source, baseline, expected=updated)

    def test_machine_lock_transition_is_blocked_before_old_lock_access(self):
        source, _ = self._prepare()
        before = store.read_pair(source)
        identity = {
            "host_id": self.ctx.host_id,
            "project_id": self.ctx.project_id,
            "cwd": str(self.ctx.project_root),
        }
        request = handoff_tests.drained_transition(
            "mark_pending_creation",
            source_thread_id=source,
            native_identity=identity,
        )
        with patch.object(machine, "directory", side_effect=machine.MachineError("unconfirmed")), \
                patch.object(project, "project_lock") as project_lock:
            with self.assertRaisesRegex(handoff.HandoffError, "machine create-thread transition is unavailable"):
                handoff.handle(request)
            project_lock.assert_not_called()
        self.assertEqual(store.read_pair(source), before)

    def test_existing_successor_reaches_native_inventory_check_and_refuses_incomplete(self):
        source, prepared = self._prepare()
        before = store.read_pair(source)
        common = {
            "source_thread_id": source,
            "successor_thread_id": handoff_tests.SUCCESSOR,
            "project_id": self.ctx.project_id,
            "operation_id": prepared["receipt"]["operation_id"],
            "handoff_sha256": prepared["receipt"]["handoff_sha256"],
            "native_list": handoff_tests.native_list([]),
        }
        bind = handoff_tests.drained_transition(
            "bind_existing_successor", **common,
            native_identity={"host_id": "local", "project_id": self.ctx.project_id,
                             "cwd": str(self.ctx.project_root)},
            native_thread={},
        )
        confirm = {"action": "confirm_existing_successor", **common}
        with patch.object(project, "resolve_project_context") as resolve:
            with self.assertRaisesRegex(handoff.HandoffError, "actual runtime thread ID"):
                handoff.handle(confirm)
            resolve.assert_not_called()
        machine_root = self.base / "machine"
        machine_root.mkdir(mode=0o700)
        old = self.base / "old" / "create-thread.lock"
        with patch.object(machine, "_setting", return_value=str(machine_root)), \
                patch.object(machine, "_legacy_paths", return_value=(old,)):
            machine.confirm_transition()
            with self.assertRaisesRegex(handoff.HandoffError, "fresh complete active and archived"):
                handoff.handle(bind)
            # A declaration by the current source cannot attest the target's history.
            target = common["successor_thread_id"]
            self.owner("handoffs", target)
            migration.attest_unit(self.ctx, "handoffs/" + target, {
                "kind": "new", "evidence_ref": "isolated-test", "revision": "new",
                "members": {name: None for name in store.MEMBERS},
            })
            created = time.time_ns() // 1_000_000
            row = handoff_tests.native_thread(target, created, title=prepared["receipt"]["successor_title"],
                                               project_id=self.ctx.project_id)
            native = handoff_tests.native_list([
                handoff_tests.native_thread(source, created, title="CUX session v1.1", project_id=self.ctx.project_id),
                row,
            ])
            with self.assertRaisesRegex(handoff.HandoffError, "handoff marker source identity differs from its unit"):
                handoff.handle(dict(bind, native_list=dict(native, active_complete=True, archived_complete=True),
                                    native_thread=dict(row, cwd=str(self.ctx.project_root), observed_at_epoch_ms=created,
                                                       model="gpt-6.3-astra", effort="xhigh", turn_count=0,
                                                       tool_ref="native:read_thread:ui")))
        self.assertEqual(store.read_pair(source), before)

    @unittest.skipUnless(sys.platform == "linux", "isolated Linux legacy handoff root")
    def test_existing_successor_handle_checks_fresh_reservation_and_history(self):
        source, prepared = self._prepare()
        target = handoff_tests.SUCCESSOR
        other = handoff_tests.OTHER
        project_id = self.ctx.project_id
        cwd = str(self.ctx.project_root)
        codex = self.base / "codex"

        def session(thread, timestamp):
            date = datetime.fromtimestamp(timestamp / 1000)
            path = (codex / "sessions" / date.strftime("%Y/%m/%d") /
                    f"rollout-{date:%Y-%m-%dT%H-%M-%S}-{thread}.jsonl")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"timestamp": timestamp, "type": "session_meta", "payload": {
                "id": thread, "session_id": thread, "source": "vscode", "timestamp": timestamp,
                "project_id": project_id, "cwd": cwd, "runtime_workspace_roots": [cwd],
            }}) + "\n", encoding="utf-8")
            return path

        def bind_thread(thread):
            binding.bind({"thread": {"id": thread, "hostId": "local", "cwd": cwd},
                          "project": {"projectId": project_id, "hostId": "local", "path": cwd,
                                      "rootPaths": [cwd], "catalog_complete": True},
                          "membership": {"id": thread, "projectId": project_id, "hostId": "local",
                                         "cwd": cwd, "history_complete": True},
                          "native_ref": "isolated-test", "connection": "not_connected",
                          "device_id": None, "device_ref": None, "owners": [], "registration_operator": None})

        started = prepared["receipt"]["prepared_at_epoch_ms"] - 5000
        source_path, = (codex / "sessions").rglob(f"*-{source}.jsonl")
        other_path = session(other, started)
        with patch.dict(os.environ, {"CODEX_THREAD_ID": other}):
            bind_thread(other)
            self.owner("handoffs", source)
            _, other_prepared = self._prepare()
        self.owner("handoffs", other)
        pairs = {thread: store.read_pair(thread) for thread in (source, other)}
        created = time.time_ns() // 1_000_000
        rollout = session(target, created)
        database = codex / "state_5.sqlite"
        with contextlib.closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE threads(id TEXT PRIMARY KEY, created_at INTEGER, created_at_ms INTEGER, "
                       "project_id TEXT, cwd TEXT, title TEXT, archived INTEGER, first_user_message TEXT, "
                       "preview TEXT, rollout_path TEXT, source TEXT, thread_source TEXT, model TEXT, reasoning_effort TEXT)")
            for thread, timestamp, title, path in (
                    (source, started, "CUX session v1.1", source_path),
                    (other, started, "CUX session v1.1", other_path),
                    (target, created, prepared["receipt"]["successor_title"], rollout)):
                db.execute("INSERT INTO threads VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (thread, timestamp // 1000, timestamp, project_id, cwd, title, int(thread == other),
                            "", "", str(path), "vscode", "user", "gpt-6.3-astra", "xhigh"))

        machine_root = self.base / "machine"
        machine_root.mkdir(mode=0o700)
        xdg = self.base / "xdg"
        xdg.mkdir(mode=0o700)
        legacy = xdg / "cux" / "handoffs"
        legacy.mkdir(parents=True, mode=0o700)
        (xdg / "cux").chmod(0o700)
        sentinel = legacy / "untouched"
        sentinel.write_bytes(b"legacy sentinel")
        old_lock = self.base / "old" / "create-thread.lock"
        identity = {"host_id": "local", "project_id": project_id, "cwd": cwd}
        source_row = handoff_tests.native_thread(source, started, title="CUX session v1.1", project_id=project_id)
        other_row = dict(source_row, thread_id=other, archived=True)
        target_row = handoff_tests.native_thread(target, created, title=prepared["receipt"]["successor_title"],
                                                  project_id=project_id)
        rows = [source_row, other_row, target_row]

        @contextlib.contextmanager
        def prior_attempt(thread):
            # The target is mentioned only in the previous attempt of this source.
            original = pairs[thread]
            operation = str(uuid.uuid4())
            receipt = dict(json.loads(original[store.RECEIPT]), superseded_operation_ids=[operation],
                           aborted_timeout_attempts=[{
                               "creation_attempt": 1, "operation_id": operation, "result": "creation_error",
                               "started_at_epoch_ms": started, "successor_thread_id": target,
                           }])
            linked = {**original, store.RECEIPT: (json.dumps(receipt, sort_keys=True) + "\n").encode("utf-8")}
            with patch.dict(os.environ, {"CODEX_THREAD_ID": thread}):
                store.write_pair(thread, linked, expected=original)
            try:
                yield
            finally:
                with patch.dict(os.environ, {"CODEX_THREAD_ID": thread}):
                    store.write_pair(thread, original, expected=linked)

        def inventory(threads):
            return dict(handoff_tests.native_list(threads), active_complete=True, archived_complete=True)

        def run_handle(thread, request):
            script = (
                "import json,sys; from pathlib import Path; from unittest.mock import patch; "
                "sys.path.insert(0,sys.argv[1]); import cux_handoff, cux_handoff_machine as machine; "
                "setting=patch.object(machine,'_setting',return_value=sys.argv[2]); setting.start(); "
                "legacy=patch.object(machine,'_legacy_paths',return_value=(Path(sys.argv[3]),)); legacy.start(); "
                "print(json.dumps(cux_handoff.handle(json.load(sys.stdin))))"
            )
            return subprocess.run(
                [sys.executable, "-B", "-c", script, str(migration_tests.TOOLS), str(machine_root), str(old_lock)],
                cwd=self.ctx.project_root, env={**os.environ, "CODEX_THREAD_ID": thread},
                input=json.dumps(dict(request, native_list=inventory(rows))), text=True, capture_output=True, timeout=30,
            )

        links = {}
        requests = {}
        for thread, checkpoint in ((source, prepared), (other, other_prepared)):
            links[thread] = {"source_thread_id": thread, "successor_thread_id": target, "project_id": project_id,
                             "operation_id": checkpoint["receipt"]["operation_id"],
                             "handoff_sha256": checkpoint["receipt"]["handoff_sha256"]}
            requests[thread] = handoff_tests.drained_transition(
                "bind_existing_successor", **links[thread], native_identity=identity,
                native_thread=dict(target_row, cwd=cwd, observed_at_epoch_ms=created, model="gpt-6.3-astra",
                                   effort="xhigh", turn_count=0, tool_ref="native:read_thread:ui"))
        with patch.dict(os.environ, {"XDG_DATA_HOME": str(xdg)}), \
                patch.object(machine, "_setting", return_value=str(machine_root)), \
                patch.object(machine, "_legacy_paths", return_value=(old_lock,)):
            machine.confirm_transition()
            rival = handoff_tests.native_thread(handoff_tests.THIRD, time.time_ns() // 1_000_000,
                                                title=target_row["title"], archived=True, project_id=project_id)
            wrong = [source_row, other_row, dict(target_row, title="other")]
            for candidates, message in ((wrong, "native target identity"), (rows + [rival], "competing native successor")):
                with self.subTest(message=message), self.assertRaisesRegex(handoff.HandoffError, message):
                    handoff.handle(dict(requests[source], native_list=inventory(candidates)))
                self.assertEqual(store.read_pair(source), pairs[source])
            with prior_attempt(other), self.assertRaisesRegex(handoff.HandoffError, "target already belongs to a handoff"):
                handoff.handle(dict(requests[source], native_list=inventory(rows)))
            self.assertEqual(store.read_pair(source), pairs[source])

            # Both active owners race for the same empty UI chat in independent runtimes.
            with contextlib.closing(sqlite3.connect(database)) as db, db:
                db.execute("UPDATE threads SET archived=0 WHERE id=?", (other,))
            other_row["archived"] = False
            with ThreadPoolExecutor(max_workers=2) as pool:
                pending = {thread: pool.submit(run_handle, thread, request) for thread, request in requests.items()}
                results = {thread: call.result() for thread, call in pending.items()}
            winners = [thread for thread, proc in results.items() if proc.returncode == 0]
            self.assertEqual(len(winners), 1, [proc.stderr for proc in results.values()])
            winner, = winners
            loser, = set(requests) - {winner}
            self.assertIn("HandoffError: target already belongs to a handoff", results[loser].stderr)
            self.assertEqual(store.read_pair(loser), pairs[loser])
            reserved = json.loads(results[winner].stdout)
            self.assertEqual(reserved["status"], "awaiting_confirmation")
            before = store.read_pair(winner)
            receipt = json.loads(before[store.RECEIPT])
            self.assertEqual((receipt["state"], receipt["creation_attempt"], receipt["creation_attempts"]),
                             ("prepared", 0, []))
            reservation = receipt["existing_successor_binding"]
            self.assertEqual(reservation["status"], "awaiting_confirmation")
            self.assertEqual({key: reservation[key] for key in links[winner]}, links[winner])
            with patch.dict(os.environ, {"CODEX_THREAD_ID": winner}):
                with self.assertRaisesRegex(handoff.HandoffError, "existing successor already reserved"):
                    handoff.handle(dict(requests[winner], native_list=inventory(rows)))
            self.assertEqual(store.read_pair(winner), before)

            with patch.dict(os.environ, {"CODEX_THREAD_ID": target}):
                bind_thread(target)
                self.owner("handoffs", winner)
                self.owner("handoffs", loser)
                confirm = {"action": "confirm_existing_successor", **links[winner]}
                with contextlib.closing(sqlite3.connect(database)) as db, db:
                    db.execute("UPDATE threads SET first_user_message=? WHERE id=?", ("wrong bootstrap", target))
                with self.assertRaisesRegex(handoff.HandoffError, "recipient did not start with the reserved bootstrap"):
                    handoff.handle(dict(confirm, native_list=inventory(rows)))
                self.assertEqual(store.read_pair(winner), before)
                with contextlib.closing(sqlite3.connect(database)) as db, db:
                    db.execute("UPDATE threads SET first_user_message=? WHERE id=?", (reserved["bootstrap_prompt"], target))
                with rollout.open("a", encoding="utf-8") as stream:
                    for kind, payload in (("turn_context", {"turn_id": str(uuid.uuid4()), "model": "gpt-6.3-astra",
                                                             "effort": "xhigh", "cwd": cwd}),
                                          ("event_msg", {"type": "user_message",
                                                         "message": reserved["bootstrap_prompt"]})):
                        stream.write(json.dumps({"timestamp": time.time_ns() // 1_000_000,
                                                 "type": kind, "payload": payload}) + "\n")
                with self.assertRaisesRegex(handoff.HandoffError, "actual runtime thread ID"):
                    handoff.handle(dict(confirm, successor_thread_id=loser, native_list=inventory(rows)))
                self.assertEqual(store.read_pair(winner), before)
                with prior_attempt(loser), self.assertRaisesRegex(handoff.HandoffError, "target already belongs to a handoff"):
                    handoff.handle(dict(confirm, native_list=inventory(rows)))
                self.assertEqual(store.read_pair(winner), before)
                competing = dict(rival, created_at_epoch_ms=time.time_ns() // 1_000_000)
                stale = dict(inventory(rows), observed_at_epoch_ms=reservation["reserved_at_epoch_ms"] - 1)
                for native, message in (
                        (inventory(rows + [competing]), "competing native successor"),
                        (inventory(wrong), "native target identity"),
                        (dict(inventory(rows), archived_complete=False), "fresh complete active and archived"),
                        (stale, "confirmation needs a fresh readback")):
                    with self.subTest(message=message), self.assertRaisesRegex(handoff.HandoffError, message):
                        handoff.handle(dict(confirm, native_list=native))
                    self.assertEqual(store.read_pair(winner), before)
                proc = run_handle(target, confirm)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(json.loads(proc.stdout)["status"], "created")
                final_pair = store.read_pair(winner)
                created_receipt = json.loads(final_pair[store.RECEIPT])
                self.assertEqual((created_receipt["state"], created_receipt["creation_attempt"]), ("created", 1))
                self.assertEqual(created_receipt["creation_attempts"][0]["origin"], "existing_ui")
                self.assertEqual(created_receipt["existing_successor_binding"]["confirmed_by"], target)
                self.assertEqual(store.read_pair(loser), pairs[loser])
            with patch.dict(os.environ, {"CODEX_THREAD_ID": winner}):
                with self.assertRaisesRegex(handoff.HandoffError, "existing successor already reserved"):
                    handoff.handle(dict(requests[winner], native_list=inventory(rows)))
                self.assertEqual(store.read_pair(winner), final_pair)
            self.assertEqual([path.name for path in legacy.iterdir()], ["untouched"])
            self.assertEqual(sentinel.read_bytes(), b"legacy sentinel")

    def test_confirmed_machine_transition_and_terminal_release(self):
        source, _ = self._prepare()
        machine_root = self.base / "machine"
        machine_root.mkdir(mode=0o700)
        old = self.base / "old" / "create-thread.lock"
        with patch.object(machine, "_setting", return_value=str(machine_root)), \
                patch.object(machine, "_legacy_paths", return_value=(old,)):
            machine.confirm_transition()
            lock_path = machine_root / self.ctx.host_id / "locks" / "create-thread.lock"
            request = handoff_tests.drained_transition("mark_pending_creation", source_thread_id=source,
                native_identity={"host_id": self.ctx.host_id, "project_id": self.ctx.project_id,
                                 "cwd": str(self.ctx.project_root)})
            pending = handoff.handle(request)
            operation = pending["receipt"]["operation_id"]
            self.assertEqual(handoff._read_create_lock(lock_path)["operation_id"], operation)
            handoff.handle({"action": "mark_creation_unknown", "source_thread_id": source,
                            "operation_id": operation})
            self.assertEqual(handoff._read_create_lock(lock_path)["operation_id"], operation)
            terminal = {"action": "record_creation_error", "source_thread_id": source,
                        "operation_id": operation, "error_ref": "rpc:terminal", "error_reason": "error",
                        "completion_kind": "rpc_error"}
            with patch.dict("os.environ", {"CODEX_THREAD_ID": handoff_tests.THIRD}):
                with self.assertRaises(handoff.HandoffError):
                    handoff.handle(terminal)
            self.assertEqual(handoff._read_create_lock(lock_path)["operation_id"], operation)
            self.assertEqual(handoff.handle(terminal)["status"], "creation_error")
            self.assertIsNone(handoff._read_create_lock(lock_path))
            self.assertTrue(handoff.handle(terminal)["idempotent"])
            old.parent.mkdir()
            old.write_text("occupied", encoding="utf-8")
            with self.assertRaisesRegex(handoff.HandoffError, "transition is unavailable"):
                handoff.handle(terminal)

    def test_two_projects_share_the_same_machine_owner(self):
        source_a, _ = self._prepare()
        env_a = {"CODEX_THREAD_ID": source_a, "CODEX_HOME": str(self.base / "codex")}
        machine_root = self.base / "machine"
        machine_root.mkdir(mode=0o700)
        other = HandoffRuntimeTests(methodName="runTest")
        other.setUp()
        self.addCleanup(other.doCleanups)
        source_b, _ = other._prepare()
        self.assertEqual(self.ctx.host_id, other.ctx.host_id)
        env_b = {"CODEX_THREAD_ID": source_b, "CODEX_HOME": str(other.base / "codex")}
        old = self.base / "old" / "create-thread.lock"

        def request(source, ctx):
            return handoff_tests.drained_transition("mark_pending_creation", source_thread_id=source,
                native_identity={"host_id": ctx.host_id, "project_id": ctx.project_id,
                                 "cwd": str(ctx.project_root)})

        with patch.object(machine, "_setting", return_value=str(machine_root)), \
                patch.object(machine, "_legacy_paths", return_value=(old,)):
            with patch.dict(os.environ, env_a):
                machine.confirm_transition()
                first = handoff.handle(request(source_a, self.ctx))
                operation = first["receipt"]["operation_id"]
                handoff.handle({"action": "mark_creation_unknown", "source_thread_id": source_a,
                                "operation_id": operation})
            lock_path = machine_root / self.ctx.host_id / "locks" / "create-thread.lock"
            with patch.dict(os.environ, env_b):
                busy = handoff.handle(request(source_b, other.ctx))
                self.assertEqual((busy["status"], busy["owner_thread_id"]), ("create_lock_busy", source_a))
                self.assertEqual(handoff._read_create_lock(lock_path)["operation_id"], operation)
            with patch.dict(os.environ, env_a):
                handoff.handle({"action": "record_creation_error", "source_thread_id": source_a,
                                "operation_id": operation, "error_ref": "rpc:terminal",
                                "error_reason": "error", "completion_kind": "rpc_error"})
            with patch.dict(os.environ, env_b):
                pending = handoff.handle(request(source_b, other.ctx))
                self.assertEqual(pending["status"], "pending_creation")
                self.assertEqual(handoff._read_create_lock(lock_path)["source_thread_id"], source_b)

    def test_binding_and_storage_errors_become_blocked_exit_two_without_details(self):
        request = {"action": "status", "source_thread_id": self.ctx.thread_id}
        with patch.object(project, "resolve_project_context",
                          side_effect=binding.BindingError("private binding path")):
            code, stderr = self._cli(request)
        self.assertEqual(code, 2)
        self.assertIn("current project binding is unavailable", stderr)
        self.assertNotIn("private binding path", stderr)

        with patch.object(migration, "read_handoff_receipt",
                          side_effect=migration.MigrationError("private storage path")):
            code, stderr = self._cli(request)
        self.assertEqual(code, 2)
        self.assertIn("project handoff storage is unavailable or invalid", stderr)
        self.assertNotIn("private storage path", stderr)

    def test_unrelated_errors_and_create_lock_busy_keep_their_types(self):
        request = {"action": "status", "source_thread_id": self.ctx.thread_id}
        with patch.object(project, "resolve_project_context", side_effect=RuntimeError("unexpected")):
            with self.assertRaisesRegex(RuntimeError, "unexpected"):
                handoff.handle(request)

        source, _ = self._prepare()
        busy = handoff.CreateLockBusy("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 17)
        with patch.object(migration, "read_unit", side_effect=busy):
            with self.assertRaises(handoff.CreateLockBusy) as raised:
                handoff.handle({"action": "status", "source_thread_id": source})
        self.assertIs(raised.exception, busy)
