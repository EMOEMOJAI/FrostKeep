"""Failure-oriented tests. No network, credentials or Proxmox host required."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

MODULE = Path(__file__).resolve().parents[1] / "lib/frostkeep/frostkeep.py"
spec = importlib.util.spec_from_file_location("frostkeep", MODULE)
fk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fk)


class FakeRunner:
    def __init__(self):
        self.calls = []
        self.objects = {}
        self.fail = lambda args: False
        self.bad_tier = False
        self.bad_size = False
        self.hide_guest = False
        self.extra_archives = False
        self.no_archive = False
        self.running_guest = False
        self.conflict = False
        self.bad_encryption = False
        self.notification_payload = None
        self.crypt_name, self.raw_name, self.extra_config = "archive", "raw", ""
        self.raw_calls = []
        self.raw_listing = [{"Path": "encrypted-object"}]
        self.raw_dry_run = [{"Remote": "encrypted-object", "Status": "OK"}]

    def __call__(self, argv, **kwargs):
        a = [str(v) for v in argv]
        self.calls.append(a)
        if "extra_env" in kwargs:
            self.raw_calls.append((a, kwargs["extra_env"]))
        if self.fail(a):
            raise fk.Failure("injected command failure")
        if a[0] == "rclone":
            a = a[3:]
            if a[:2] == ["config", "redacted"]:
                crypt_type = "s3" if self.bad_encryption else "crypt"
                return (f"[{self.crypt_name}]\ntype = {crypt_type}\nremote = {self.raw_name}:example-bucket/archives\n"
                        f"[{self.raw_name}]\ntype = s3\nprovider = AWS\n{self.extra_config}")
            if a[0] == "lsf":
                return ""
            if a[0] == "copyto":
                if Path(a[1]).is_file():
                    tier = a[a.index("--s3-storage-class") + 1]
                    self.objects[a[2]] = {"data": Path(a[1]).read_bytes(), "Tier": tier}
                else:
                    Path(a[2]).write_bytes(self.objects[a[1]]["data"])
                return ""
            if a[:2] == ["lsjson", "frostkeepraw:"]:
                return json.dumps(self.raw_listing)
            if a[0] == "lsjson":
                if "--stat" in a:
                    if a[1] not in self.objects:
                        raise fk.Failure("Remote object is missing")
                    obj = self.objects[a[1]]
                    return json.dumps({"Size": len(obj["data"]) + int(self.bad_size), "Tier": "STANDARD" if self.bad_tier else obj["Tier"], "IsDir": False})
                prefix = a[1].rstrip("/") + "/"
                return json.dumps([{"Path": key[len(prefix):], "Size": len(obj["data"]), "Tier": obj["Tier"]}
                                   for key, obj in self.objects.items() if key.startswith(prefix) and not (self.hide_guest and key.endswith(".zst"))])
            if a[0] == "cat":
                payload = self.objects[a[1]]["data"]
                if "--count" in a:
                    payload = payload[:int(a[a.index("--count") + 1])]
                if kwargs.get("max_output_bytes") is not None and len(payload) > kwargs["max_output_bytes"]:
                    raise fk.Failure("Command output exceeds the configured limit")
                if kwargs.get("output_file") is not None:
                    if kwargs.get("output_check") is not None:
                        kwargs["output_check"](len(payload))
                    kwargs["output_file"].write(payload)
                    return ""
                return payload.decode()
            if a[:2] == ["backend", "encode"]:
                return json.dumps(["encrypted-run/encrypted-object"])
            if a[:2] == ["backend", "restore"] and "--dry-run" in a:
                return json.dumps(self.raw_dry_run)
            if a[:2] == ["backend", "restore"]:
                return json.dumps([{"Remote": "encrypted-object", "Status": "OK"}])
            if a[:2] == ["backend", "restore-status"]:
                return json.dumps([{"Remote": "unselected-object", "RestoreStatus": None},
                                   {"Remote": "encrypted-object", "RestoreStatus": {"IsRestoreInProgress": True}}])
        if a[:2] == ["qm", "list"]:
            return "VMID NAME STATUS\n101 example running\n"
        if a[:2] == ["pct", "list"]:
            return "VMID Status Name\n201 running example\n"
        if a[0] == "vzdump":
            if self.no_archive:
                return ""
            ident = a[1]
            kind, ext = ("qemu", "vma") if ident == "101" else ("lxc", "tar")
            directory = Path(a[a.index("--dumpdir") + 1])
            name = f"vzdump-{kind}-{ident}-2026_01_01-00_00_00"
            (directory / (name + "." + ext + ".zst")).write_bytes(b"guest archive payload")
            (directory / (name + ".log")).write_text("completed backup\n")
            if self.extra_archives:
                (directory / (name + "_01." + ext + ".zst")).write_bytes(b"duplicate")
            return ""
        if a[0] == "perl":
            return json.dumps({"hasFeature": 1})
        if a[0] == "pvesh":
            return json.dumps([{"vmid": 901}] if self.conflict else [])
        if a[0] == "pvenode":
            return "[]"
        if a[0] in ("qm", "pct") and a[1] == "status":
            return "status: running" if self.running_guest else "status: stopped"
        if a[0] == "/test/notify":
            self.notification_payload = json.loads(kwargs["input_text"])
        return ""


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        # macOS /var is a symlink; use the physical temp path.
        self.root = Path(self.temp.name).resolve()
        self.cfg = copy.deepcopy(fk.DEFAULTS)
        self.cfg.update(staging_dir=str(self.root / "staging"), state_dir=str(self.root / "state"),
                        rclone_config=str(self.root / "rclone.conf"), lock_file=str(self.root / "run.lock"),
                        minimum_free_bytes=1, host_required_paths=[], host_optional_paths=[],
                        cluster_database=str(self.root / "cluster.db"))
        (self.root / "rclone.conf").write_text("fake")
        (self.root / "rclone.conf").chmod(0o600)
        with contextlib.closing(sqlite3.connect(self.root / "cluster.db")) as db:
            db.execute("create table config(value text)")
            db.commit()
        self.run = FakeRunner()
        self.which = patch.object(fk.shutil, "which", return_value="/usr/bin/fake")
        self.which.start()
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()
        self.host = patch.object(fk, "pack_host", side_effect=self.pack)
        self.host.start()

    def tearDown(self):
        self.host.stop()
        self.output.__exit__(None, None, None)
        self.which.stop()
        self.temp.cleanup()

    @staticmethod
    def pack(cfg, work, inventories, run):
        path = work / "hostconfig.tar.gz"
        path.write_bytes(b"host archive payload")
        return path

    def backup(self, **kwargs):
        return fk.Backup(self.cfg, self.run).execute(**kwargs)

    def latest(self):
        return json.loads((Path(self.cfg["state_dir"]) / "latest.json").read_text())

    def assert_no_complete(self):
        self.assertFalse(any(k.endswith("/COMPLETE.json") for k in self.run.objects))

    def restore_fixture(self):
        self.backup()
        manifest = self.latest()
        entry = next(e for e in manifest["files"] if e["role"] == "guest")
        local = self.root / "restore.zst"
        local.write_bytes(b"guest archive payload")
        local.chmod(0o600)
        return fk.Restore(self.cfg, self.run), manifest["run_id"], entry, local

    def test_success_isolated_coverage_and_tiers(self):
        staging = fk.private_dir(self.cfg["staging_dir"])
        unrelated = staging / "vzdump-qemu-999-older.vma.zst"
        unrelated.write_bytes(b"must not upload or delete")
        # Guest-like digits in the random run ID must not affect this check.
        with patch.object(fk.uuid, "uuid4") as run_uuid:
            run_uuid.return_value.hex = "abcdef999abc01234567890123456789"
            self.assertEqual(self.backup(), 0)
        manifest = self.latest()
        self.assertTrue(manifest["full_scope"])
        self.assertEqual(manifest["status"], "complete")
        self.assertEqual(len([e for e in manifest["files"] if e["role"] == "guest"]), 2)
        self.assertTrue(unrelated.exists())
        self.assertFalse(any(k.rsplit("/", 1)[-1] == unrelated.name for k in self.run.objects))
        self.assertFalse(list((staging / manifest["run_id"]).glob("*/*.zst")))
        fk.Restore(self.cfg, self.run).manifest(manifest["run_id"])
        self.assertTrue(all("--immutable" in c for c in self.run.calls if "copyto" in c))

    def test_check_never_dumps_or_uploads(self):
        self.backup(check=True)
        self.assertFalse(any(c[0] == "vzdump" or "copyto" in c for c in self.run.calls))
        self.assertFalse(self.run.objects)

    def test_either_inventory_query_failure_stops_before_upload(self):
        for cmd in ("qm", "pct"):
            self.run.fail = lambda a, cmd=cmd: a[:2] == [cmd, "list"]
            with self.assertRaises(fk.Failure):
                self.backup()
            self.assertFalse(self.run.objects)

    def test_unknown_guest_rejected_before_upload(self):
        with self.assertRaises(fk.Failure):
            self.backup(requested=[999])
        self.assertFalse(self.run.objects)

    def test_malformed_and_empty_inventories_are_rejected(self):
        for value in ("", "not an inventory", "VMID NAME\ninvalid guest\n", "VMID NAME\n"):
            with self.subTest(value=value), self.assertRaises(fk.Failure):
                fk.discover(lambda argv: value)

    def test_duplicate_guest_inventory_is_rejected(self):
        with self.assertRaises(fk.Failure):
            fk.discover(lambda argv: "VMID NAME\n101 duplicate\n")

    def test_empty_selection_rejected(self):
        self.cfg["exclude_guests"] = [101, 201]
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assertFalse(self.run.objects)

    def test_unencrypted_destination_rejected(self):
        self.run.bad_encryption = True
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assertFalse(self.run.objects)

    def test_overlap_rejected(self):
        with fk.Lock(self.cfg["lock_file"]):
            with self.assertRaises(fk.Failure):
                self.backup()
        self.assertFalse(self.run.objects)

    def test_host_tar_error_is_fatal(self):
        fk.pack_host.side_effect = fk.Failure("tar failed")
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assertEqual(self.latest()["status"], "failed")
        self.assert_no_complete()
        self.assertFalse(any(c[0] == "vzdump" for c in self.run.calls))

    def test_failed_dump_continues_other_guest_but_fails_run(self):
        self.run.fail = lambda a: a[:2] == ["vzdump", "101"]
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assertEqual([g["status"] for g in self.latest()["guests"]], ["failed", "complete"])
        self.assert_no_complete()

    def test_failed_upload_preserves_archive(self):
        self.run.fail = lambda a: "copyto" in a and a[4].endswith(".zst")
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assertEqual(len(list(Path(self.cfg["staging_dir"]).glob("*/*/*.zst"))), 2)
        self.assert_no_complete()

    def test_failed_metadata_upload_fails_guest_and_preserves_dump(self):
        self.run.fail = lambda a: "copyto" in a and a[4].endswith(".log")
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assertEqual(len(list(Path(self.cfg["staging_dir"]).glob("*/*/*.zst"))), 2)
        self.assert_no_complete()

    def test_missing_or_duplicate_archive_fails(self):
        for flag in ("no_archive", "extra_archives"):
            with self.subTest(flag=flag):
                setattr(self.run, flag, True)
                with self.assertRaises(fk.Failure):
                    self.backup()
                setattr(self.run, flag, False)
                self.assert_no_complete()

    def test_corrupt_compressed_dump_is_not_uploaded(self):
        self.run.fail = lambda a: a[0] == "zstd"
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assertFalse(any(k.endswith(".zst") for k in self.run.objects))

    def test_remote_coverage_failure_prevents_completion(self):
        self.run.hide_guest = True
        with self.assertRaises(fk.Failure):
            self.backup()
        self.assert_no_complete()

    def test_wrong_tier_or_size_prevents_completion(self):
        for attr in ("bad_tier", "bad_size"):
            with self.subTest(attr=attr):
                setattr(self.run, attr, True)
                with self.assertRaises(fk.Failure):
                    self.backup()
                setattr(self.run, attr, False)
                self.assert_no_complete()

    def test_manifest_or_completion_upload_failure_not_success(self):
        for name in ("MANIFEST.json", "COMPLETE.json"):
            self.run.fail = lambda a, name=name: "copyto" in a and a[5].endswith("/" + name)
            with self.assertRaises(fk.Failure):
                self.backup()
            self.assertEqual(self.latest()["status"], "failed")
            self.assert_no_complete()

    def test_signal_records_interrupted_and_retains_archive(self):
        original = self.run
        def interrupted(argv, **kwargs):
            if "copyto" in argv and str(argv[4]).endswith(".zst"):
                raise fk.Interrupted("injected termination")
            return original(argv, **kwargs)
        with self.assertRaises(fk.Interrupted):
            fk.Backup(self.cfg, interrupted).execute()
        self.assertEqual(self.latest()["status"], "interrupted")
        self.assertTrue(list(Path(self.cfg["staging_dir"]).glob("*/*/*.zst")))
        self.assert_no_complete()

    def test_repeat_runs_have_unique_destinations(self):
        self.backup()
        first = self.latest()["run_id"]
        self.backup()
        self.assertNotEqual(first, self.latest()["run_id"])
        self.assertEqual(len([k for k in self.run.objects if k.endswith("/COMPLETE.json")]), 2)

    def test_stale_status_detects_unlocked_incomplete_run(self):
        self.backup()
        data = self.latest()
        data["status"] = "running"
        fk.atomic_json(Path(self.cfg["state_dir"]) / "latest.json", data)
        self.assertEqual(fk.status(self.cfg), 1)

    def test_status_reports_unsafe_lock_distinctly_from_interruption(self):
        self.backup()
        data = self.latest()
        data["status"] = "running"
        fk.atomic_json(Path(self.cfg["state_dir"]) / "latest.json", data)
        Path(self.cfg["lock_file"]).write_text("")
        Path(self.cfg["lock_file"]).chmod(0o666)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(fk.status(self.cfg), 1)
        status = json.loads(output.getvalue())["status"]
        self.assertEqual(status, "running (lock file unsafe or unreadable; inspect it)")

    def test_notification_does_not_include_guest_names_or_remote(self):
        self.cfg["notification_command"] = ["/test/notify"]
        self.backup()
        self.assertEqual(self.run.notification_payload["status"], "complete")
        self.assertNotIn("guests", self.run.notification_payload)
        self.assertNotIn("remote", self.run.notification_payload)

    def test_notification_failure_keeps_verified_backup_complete(self):
        self.cfg["notification_command"] = ["/test/notify"]
        self.run.fail = lambda argv: argv[0] == "/test/notify"
        with contextlib.redirect_stderr(io.StringIO()):
            self.backup()
        manifest = self.latest()
        self.assertEqual(manifest["status"], "complete")
        fk.Restore(self.cfg, self.run).manifest(manifest["run_id"])
        self.assertTrue((Path(self.cfg["staging_dir"]) / manifest["run_id"] / "notification.json").exists())

    def test_restore_download_checks_hash_and_refuses_overwrite(self):
        restore, run_id, entry, local = self.restore_fixture()
        directory = self.root / "downloads"
        dest = restore.download(run_id, entry["path"], directory)
        self.assertEqual(dest.read_bytes(), local.read_bytes())
        with self.assertRaises(fk.Failure):
            restore.download(run_id, entry["path"], directory)

    def test_corrupt_download_is_not_published(self):
        restore, run_id, entry, local = self.restore_fixture()
        key = fk.remote_join(self.cfg["remote"], run_id + "/" + entry["path"])
        self.run.objects[key]["data"] = b"corrupted"
        with self.assertRaises(fk.Failure):
            restore.download(run_id, entry["path"], self.root / "downloads")
        self.assertFalse((self.root / "downloads" / entry["path"]).exists())

    def test_tampered_manifest_rejected(self):
        restore, run_id, entry, local = self.restore_fixture()
        key = fk.remote_join(self.cfg["remote"], run_id + "/MANIFEST.json")
        self.run.objects[key]["data"] += b" "
        with self.assertRaises(fk.Failure):
            restore.manifest(run_id)

    def test_failed_or_incomplete_run_is_not_restorable(self):
        restore, run_id, entry, local = self.restore_fixture()
        key = fk.remote_join(self.cfg["remote"], run_id + "/COMPLETE.json")
        del self.run.objects[key]
        with self.assertRaises(fk.Failure):
            restore.manifest(run_id)

    def test_retrieval_defaults_to_plan_and_targets_one_encrypted_object(self):
        restore, run_id, entry, local = self.restore_fixture()
        restore.request(run_id, entry["path"])
        self.assertFalse(any("restore" in c for c in self.run.calls))
        self.assertEqual(self.run.raw_calls, [])
        self.assert_nothing_raw_in_argv()
        restore.request(run_id, entry["path"], execute=True)
        prefix = ["rclone", "--config", self.cfg["rclone_config"]]
        options = ["-o", "priority=Bulk", "-o", "lifetime=3"]
        self.assertEqual([argv for argv, _ in self.run.raw_calls], [
            prefix + ["lsjson", "frostkeepraw:", "--recursive", "--files-only"],
            prefix + ["backend", "restore", "frostkeepraw:", "--dry-run", *options, "--json"],
            prefix + ["backend", "restore", "frostkeepraw:", *options, "--json"]])
        for _, extra_env in self.run.raw_calls:
            self.assertEqual(extra_env, dict(self.RAW_ENV, RCLONE_INCLUDE="/encrypted-object"))
        self.assertFalse(any(entry["path"] in c for c in self.run.calls if "restore" in c))
        self.assert_nothing_raw_in_argv()

    RAW_ENV = {"RCLONE_CONFIG_FROSTKEEPRAW_TYPE": "alias",
               "RCLONE_CONFIG_FROSTKEEPRAW_REMOTE": "raw:example-bucket/archives/encrypted-run"}

    def assert_nothing_raw_in_argv(self):
        for argument in (a for call in self.run.calls for a in call):
            for private in ("example-bucket", "encrypted-run", "encrypted-object"):
                self.assertNotIn(private, argument)

    def test_retrieval_requests_nothing_unless_selection_is_exactly_one_object(self):
        restore, run_id, entry, local = self.restore_fixture()
        for attribute, field in (("raw_listing", "Path"), ("raw_dry_run", "Remote")):
            selected = {field: "encrypted-object", "Status": "OK"}
            good = getattr(self.run, attribute)
            for rows in ([], [selected, selected], [selected, {field: "other"}], [{field: "other"}],
                         [{field: "nested/encrypted-object"}], [{}], ["encrypted-object"], {}, None):
                with self.subTest(attribute=attribute, rows=rows):
                    self.run.raw_calls.clear()
                    setattr(self.run, attribute, rows)
                    with self.assertRaisesRegex(fk.Failure, "^Retrieval selection did not match exactly one object$"):
                        restore.request(run_id, entry["path"], execute=True)
                    self.assertTrue(self.run.raw_calls)
                    self.assertFalse(any("restore" in argv and "--dry-run" not in argv for argv, _ in self.run.raw_calls))
                    if attribute == "raw_listing":
                        self.assertFalse(any("restore" in argv for argv, _ in self.run.raw_calls))
            setattr(self.run, attribute, good)

    def test_retrieval_requests_nothing_when_a_selection_check_fails(self):
        restore, run_id, entry, local = self.restore_fixture()
        for command in ("lsjson", "--dry-run"):
            with self.subTest(command=command):
                self.run.raw_calls.clear()
                self.run.fail = lambda argv: "frostkeepraw:" in argv and command in argv
                with self.assertRaises(fk.Failure):
                    restore.request(run_id, entry["path"], execute=True)
                self.assertIn(command, self.run.raw_calls[-1][0])
                self.assertFalse(any("restore" in argv and "--dry-run" not in argv for argv, _ in self.run.raw_calls))

    def test_only_retrieval_commands_receive_extra_environment(self):
        restore, run_id, entry, local = self.restore_fixture()
        restore.download(run_id, entry["path"], self.root / "downloads")
        restore.guest(run_id, entry["path"], local, 901, "local-zfs", execute=True)
        self.assertEqual(self.run.raw_calls, [])
        self.assertFalse(any("frostkeepraw:" in argument for call in self.run.calls for argument in call))

    def test_reserved_remote_name_blocks_retrieval_but_not_backup(self):
        restore, run_id, entry, local = self.restore_fixture()
        for attribute, name in (("crypt_name", "FrostKeepRaw"), ("raw_name", "frostkeepraw"), ("raw_name", "FROSTKEEPRAW")):
            with self.subTest(attribute=attribute, name=name), patch.object(self.run, attribute, name):
                remote = name + ":" if attribute == "crypt_name" else self.cfg["remote"]
                with patch.dict(self.cfg, remote=remote):
                    self.assertIn(":example-bucket/archives", restore.rclone.encryption())
                    with self.assertRaisesRegex(fk.Failure, "^The remote name frostkeepraw is reserved$"):
                        restore.rclone.raw_object(run_id + "/" + entry["path"])
                    self.assertEqual(self.backup(), 0)
        self.assertEqual(self.run.raw_calls, [])

    def test_unrelated_section_with_reserved_name_is_accepted(self):
        restore, run_id, entry, local = self.restore_fixture()
        self.run.extra_config = "[frostkeepraw]\ntype = local\n"
        self.assertEqual(restore.rclone.encryption(), "raw:example-bucket/archives")
        self.assertEqual(restore.rclone.raw_object(run_id + "/" + entry["path"]),
                         "raw:example-bucket/archives/encrypted-run/encrypted-object")

    def test_guest_restore_plan_and_no_force_or_start(self):
        restore, run_id, entry, local = self.restore_fixture()
        restore.guest(run_id, entry["path"], local, 901, "local-zfs")
        self.assertFalse(any(c[0] == "qmrestore" for c in self.run.calls))
        restore.guest(run_id, entry["path"], local, 901, "local-zfs", execute=True)
        command = next(c for c in self.run.calls if c[0] == "qmrestore")
        self.assertNotIn("--force", command)
        self.assertEqual(command[command.index("--start") + 1], "0")

    def test_retrieval_status_selects_exact_object_from_directory(self):
        restore, run_id, entry, local = self.restore_fixture()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            restore.retrieval_status(run_id, entry["path"])
        value = json.loads(output.getvalue())
        self.assertEqual(value["Remote"], "encrypted-object")
        self.assertEqual(self.run.raw_calls, [
            (["rclone", "--config", self.cfg["rclone_config"], "backend", "restore-status", "frostkeepraw:",
              "-o", "all", "--json"], self.RAW_ENV)])
        self.assert_nothing_raw_in_argv()

    def test_restore_rejects_world_readable_local_archive(self):
        restore, run_id, entry, local = self.restore_fixture()
        local.chmod(0o644)
        with self.assertRaises(fk.Failure):
            restore.guest(run_id, entry["path"], local, 901, "local-zfs", execute=True)

    def test_guest_restore_rejects_existing_id_and_original_id(self):
        restore, run_id, entry, local = self.restore_fixture()
        with self.assertRaises(fk.Failure):
            restore.guest(run_id, entry["path"], local, entry["guest_id"], "local-zfs", execute=True)
        self.run.conflict = True
        with self.assertRaises(fk.Failure):
            restore.guest(run_id, entry["path"], local, 901, "local-zfs", execute=True)
        self.assertFalse(any(c[0] == "qmrestore" for c in self.run.calls))

    def test_guest_restore_rejects_modified_local_file(self):
        restore, run_id, entry, local = self.restore_fixture()
        local.write_bytes(b"tampered")
        with self.assertRaises(fk.Failure):
            restore.guest(run_id, entry["path"], local, 901, "local-zfs", execute=True)

    def test_restore_traversal_and_options_rejected(self):
        for path in ("../secret", "/etc/shadow", "a/../../b", "--config", "a\nb", "a//b", "a\\b"):
            with self.subTest(path=path), self.assertRaises(fk.Failure):
                fk.relative_path(path)

    def test_symlink_staging_is_rejected(self):
        (self.root / "target").mkdir()
        Path(self.cfg["staging_dir"]).symlink_to(self.root / "target")
        with self.assertRaises(fk.Failure):
            self.backup()

    def test_private_config_permissions_and_unknown_keys(self):
        path = self.root / "config.json"
        path.write_text(json.dumps(self.cfg))
        path.chmod(0o644)
        with self.assertRaises(fk.Failure):
            fk.load_config(path)
        path.chmod(0o600)
        self.assertEqual(fk.load_config(path)["remote"], "archive:")
        data = dict(self.cfg, typo=True)
        path.write_text(json.dumps(data))
        with self.assertRaises(fk.Failure):
            fk.load_config(path)

    def interrupted_fixture(self):
        self.run.fail = lambda a: a[:2] == ["vzdump", "201"]
        with self.assertRaises(fk.Failure):
            self.backup()
        old = self.latest()
        self.run.fail = lambda a: False
        self.run.calls.clear()
        return old

    def test_resume_plan_does_not_dump_or_upload(self):
        old = self.interrupted_fixture()
        fk.resume_backup(self.cfg, old["run_id"], run=self.run)
        self.assertFalse(any(a[0] == "vzdump" or "copyto" in a for a in self.run.calls))

    def test_resume_reuses_completed_archive_and_restore_resolves_origin(self):
        old = self.interrupted_fixture()
        fk.resume_backup(self.cfg, old["run_id"], execute=True, run=self.run)
        fresh = self.latest()
        self.assertNotEqual(old["run_id"], fresh["run_id"])
        self.assertEqual([a[1] for a in self.run.calls if a[0] == "vzdump"], ["201"])
        archive = next(e for e in fresh["files"] if e.get("guest_id") == 101 and e["role"] == "guest")
        self.assertEqual(archive["source_run"], old["run_id"])
        self.assertIn(f"archive:{old['run_id']}/FAILED.json", self.run.objects)
        restore = fk.Restore(self.cfg, self.run)
        restore.download(fresh["run_id"], archive["path"], self.root / "download")
        self.assertEqual((self.root / "download" / archive["path"]).read_bytes(), b"guest archive payload")
        self.assertFalse(any("copyto" in a and a[3].startswith("archive:") and fresh["run_id"] in a[3] for a in self.run.calls))

    def test_resume_refuses_changed_storage_context(self):
        old = self.interrupted_fixture()
        self.cfg["remote"] = "archive:changed"
        with self.assertRaises(fk.Failure):
            fk.resume_backup(self.cfg, old["run_id"], execute=True, run=self.run)
        self.assertFalse(any(a[0] == "vzdump" for a in self.run.calls))

    def test_resume_refuses_changed_exclusions(self):
        old = self.interrupted_fixture()
        self.cfg["exclude_guests"] = [201]
        with self.assertRaises(fk.Failure):
            fk.resume_backup(self.cfg, old["run_id"], execute=True, run=self.run)
        self.assertFalse(any(a[0] == "vzdump" for a in self.run.calls))

    def test_resume_rechecks_remote_objects_before_writes(self):
        old = self.interrupted_fixture()
        self.run.bad_size = True
        with self.assertRaises(fk.Failure):
            fk.resume_backup(self.cfg, old["run_id"], execute=True, run=self.run)
        self.assertFalse(any("copyto" in a for a in self.run.calls))

    def test_resume_and_cleanup_refuse_active_lock(self):
        old = self.interrupted_fixture()
        with fk.Lock(self.cfg["lock_file"]):
            for action in (lambda: fk.resume_backup(self.cfg, old["run_id"], run=self.run),
                           lambda: fk.cleanup(self.cfg, old["run_id"], run=self.run)):
                with self.assertRaises(fk.Failure):
                    action()

    def test_proxmox_worker_outliving_client_blocks_recovery(self):
        with self.assertRaises(fk.Failure):
            fk.assert_no_active_tasks(lambda argv, **kwargs: '[{"type":"vzdump"}]')
        with self.assertRaises(fk.Failure):
            fk.assert_no_active_tasks(lambda argv, **kwargs: '[{"unexpected":true}]')

    def test_cleanup_plan_and_execution_preserve_remote_and_audit(self):
        self.cfg["keep_local_archives"] = True
        self.backup()
        data = self.latest()
        work = Path(self.cfg["staging_dir"]) / data["run_id"]
        objects = copy.deepcopy(self.run.objects)
        fk.cleanup(self.cfg, data["run_id"], run=self.run)
        self.assertTrue(work.is_dir())
        fk.cleanup(self.cfg, data["run_id"], execute=True, run=self.run)
        self.assertFalse(work.exists())
        self.assertEqual(objects, self.run.objects)
        self.assertTrue((Path(self.cfg["state_dir"]) / "cleanup" / (data["run_id"] + ".json")).is_file())

    def test_cleanup_requires_incomplete_acknowledgment_and_rejects_symlinks(self):
        old = self.interrupted_fixture()
        with self.assertRaises(fk.Failure):
            fk.cleanup(self.cfg, old["run_id"], execute=True, run=self.run)
        work = Path(self.cfg["staging_dir"]) / old["run_id"]
        (work / "outside").symlink_to(self.root / "cluster.db")
        with self.assertRaises(fk.Failure):
            fk.cleanup(self.cfg, old["run_id"], execute=True, allow_incomplete=True, run=self.run)
        self.assertTrue(work.is_dir())

    def test_partial_success_does_not_reset_freshness(self):
        self.backup(requested=[101])
        self.assertFalse(self.latest()["full_scope"])
        self.assertFalse((Path(self.cfg["state_dir"]) / "last-success.json").exists())
        self.assertEqual(fk.health(self.cfg), 1)

    def test_full_success_and_overdue_health(self):
        self.backup()
        self.assertEqual(fk.health(self.cfg), 0)
        future = fk.dt.datetime.now(fk.dt.timezone.utc) + fk.dt.timedelta(hours=self.cfg["maximum_backup_age_hours"] + 1)
        self.assertEqual(fk.health(self.cfg, now=future), 1)

    def test_subset_success_cannot_hide_failed_full_backup(self):
        self.backup()
        self.interrupted_fixture()
        self.backup(requested=[101])
        self.assertEqual(fk.health(self.cfg), 1)

    def test_resume_does_not_make_old_guest_snapshots_fresh(self):
        self.backup()
        path = Path(self.cfg["state_dir"]) / "last-success.json"
        data = json.loads(path.read_text())
        old = fk.dt.datetime.now(fk.dt.timezone.utc) - fk.dt.timedelta(hours=self.cfg["maximum_backup_age_hours"] + 1)
        entry = next(e for e in data["files"] if e["role"] == "guest")
        entry["source_run"] = old.strftime("%Y%m%dT%H%M%SZ-") + "a" * 12
        fk.atomic_json(path, data)
        self.assertEqual(fk.health(self.cfg), 1)

    def test_preflight_failure_records_attempt_and_notifies_without_identifiers(self):
        self.cfg["notification_command"] = ["/test/notify"]
        self.run.bad_encryption = True
        with self.assertRaises(fk.Failure):
            fk.backup_invocation(self.cfg, self.backup, self.run)
        self.assertEqual(self.run.notification_payload["event"], "backup_invocation")
        self.assertEqual(self.run.notification_payload["status"], "failed")
        self.assertNotIn("remote", self.run.notification_payload)
        self.assertEqual(fk.health(self.cfg, notify=True, run=self.run), 1)
        self.assertIn("backup_invocation_failed", self.run.notification_payload["reasons"])

    def test_health_delivery_failure_is_nonzero_and_retried(self):
        self.cfg["notification_command"] = ["/test/notify"]
        self.run.fail = lambda a: a[0] == "/test/notify"
        self.assertEqual(fk.health(self.cfg, notify=True, run=self.run), 2)
        self.run.fail = lambda a: False
        self.assertEqual(fk.health(self.cfg, notify=True, run=self.run), 1)
        self.assertEqual(self.run.notification_payload["status"], "unhealthy")

    def test_unwritable_state_does_not_prevent_failure_notification(self):
        self.cfg["notification_command"] = ["/test/notify"]
        with patch.object(fk, "private_dir", side_effect=OSError("state unavailable")):
            with self.assertRaises(OSError):
                fk.backup_invocation(self.cfg, lambda: None, self.run)
        self.assertEqual(self.run.notification_payload["status"], "failed")

    def test_corrupt_state_emits_health_alert(self):
        self.backup()
        (Path(self.cfg["state_dir"]) / "latest.json").write_text("corrupt")
        self.cfg["notification_command"] = ["/test/notify"]
        self.assertEqual(fk.health(self.cfg, notify=True, run=self.run), 1)
        self.assertIn("invalid_health_state", self.run.notification_payload["reasons"])

    def test_retained_archives_are_private(self):
        self.cfg["keep_local_archives"] = True
        self.backup()
        archives = list(Path(self.cfg["staging_dir"]).glob("*/*/*.zst"))
        self.assertEqual(len(archives), 2)
        self.assertTrue(all(a.stat().st_mode & 0o077 == 0 for a in archives))

    def test_real_host_packer_fails_closed_and_snapshots_database(self):
        self.host.stop()
        work = fk.private_dir(self.root / "host-test")
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[0] == "tar":
                raise fk.Failure("tar failed")
            return "inventory\n"
        with self.assertRaises(fk.Failure):
            fk.pack_host(self.cfg, work, {"qemu": "VMID", "lxc": "VMID"}, run)
        self.assertTrue((work / "inventory/config.db").is_file())
        self.assertTrue(any(c[0] == "tar" for c in calls))


class LockTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name).resolve() / "run.lock"
        self.opened = []
        real_open = os.open
        def tracking_open(*args, **kwargs):
            fd = real_open(*args, **kwargs)
            self.opened.append(fd)
            return fd
        patcher = patch.object(fk.os, "open", side_effect=tracking_open)
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_closed(self, lock):
        self.assertIsNone(lock.fd)
        for fd in self.opened:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def assert_unsafe(self):
        lock = fk.Lock(self.path)
        with self.assertRaises(fk.Failure) as caught:
            lock.__enter__()
        self.assertNotIsInstance(caught.exception, fk.LockBusy)
        self.assertEqual(str(caught.exception), "Lock file is unsafe or cannot be opened")
        self.assert_closed(lock)

    def test_held_lock_is_busy_and_closes_descriptor(self):
        with fk.Lock(self.path):
            self.opened.clear()
            lock = fk.Lock(self.path)
            with self.assertRaises(fk.LockBusy):
                lock.__enter__()
            self.assertEqual(len(self.opened), 1)
            self.assert_closed(lock)
        with fk.Lock(self.path):
            pass

    def test_symlink_lock_is_unsafe_not_busy(self):
        target = self.path.with_name("target")
        target.write_text("")
        target.chmod(0o600)
        self.path.symlink_to(target)
        self.assert_unsafe()

    def test_group_writable_lock_is_unsafe_not_busy(self):
        self.path.write_text("")
        self.path.chmod(0o620)
        self.assert_unsafe()
        self.assertEqual(len(self.opened), 1)

    def test_directory_lock_is_unsafe_not_busy(self):
        self.path.mkdir()
        self.assert_unsafe()

    def test_non_locking_safety_check(self):
        self.assertFalse(fk.lock_unsafe(self.path))
        self.assertFalse(fk.lock_unsafe(self.path.with_name("absent") / "run.lock"))
        self.assertFalse(self.path.exists())
        self.path.write_text("")
        self.path.chmod(0o600)
        with patch.object(fk.fcntl, "flock", side_effect=AssertionError("check must not lock")):
            self.assertFalse(fk.lock_unsafe(self.path))
        self.path.chmod(0o620)
        self.assertTrue(fk.lock_unsafe(self.path))
        self.path.unlink()
        self.path.symlink_to(self.path.with_name("target"))
        self.assertTrue(fk.lock_unsafe(self.path))
        self.path.unlink()
        self.path.mkdir()
        self.assertTrue(fk.lock_unsafe(self.path))
        self.path.rmdir()
        os.mkfifo(self.path, 0o600)
        self.assertTrue(fk.lock_unsafe(self.path))
        for fd in self.opened:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_default_lock_is_in_private_runtime_directory(self):
        self.assertEqual(fk.DEFAULTS["lock_file"], "/run/frostkeep/frostkeep.lock")

    def test_example_config_validates_and_names_default_lock(self):
        example = MODULE.parents[2] / "config/frostkeep.example.json"
        path = self.path.with_name("config.json")
        path.write_text(example.read_text())
        path.chmod(0o600)
        cfg = fk.load_config(path)
        self.assertEqual(cfg["lock_file"], "/run/frostkeep/frostkeep.lock")
        self.assertEqual(cfg["lock_file"], fk.DEFAULTS["lock_file"])

    def umask(self, value):
        previous = os.umask(value)
        self.addCleanup(os.umask, previous)
        return previous

    def test_missing_parent_is_created_private_under_any_umask(self):
        base = self.path.parent
        base.chmod(0o755)
        for index, mask in enumerate((0o022, 0o000, 0o077, 0o277)):
            with self.subTest(umask=oct(mask)):
                self.umask(mask)
                lock = base / f"frostkeep-{index}" / "frostkeep.lock"
                with fk.Lock(lock):
                    # Lock leaves the process umask alone.
                    self.assertEqual(os.umask(mask), mask)
                    self.assertEqual(lock.parent.stat().st_mode & 0o7777, 0o700)
                    self.assertEqual(lock.stat().st_mode & 0o777, 0o600 & ~mask)
                self.assertEqual(base.stat().st_mode & 0o7777, 0o755)
                self.assertTrue(lock.is_file())
        for fd in self.opened:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_only_the_lock_parent_is_made_private(self):
        self.umask(0o022)
        ancestor = self.path.parent / "ancestor"
        lock = ancestor / "frostkeep" / "frostkeep.lock"
        with fk.Lock(lock):
            pass
        self.assertEqual(lock.parent.stat().st_mode & 0o7777, 0o700)
        # Missing ancestors keep today's mkdir defaults.
        self.assertEqual(ancestor.stat().st_mode & 0o7777, 0o755)
        with fk.Lock(lock):
            pass
        self.assertEqual(lock.parent.stat().st_mode & 0o7777, 0o700)

    def test_sticky_world_writable_parent_is_used_unchanged(self):
        parent = self.path.parent / "shared"
        parent.mkdir()
        parent.chmod(0o1777)
        self.umask(0o022)
        lock = parent / "run.lock"
        with fk.Lock(lock):
            pass
        with fk.Lock(lock):
            pass
        self.assertEqual(parent.stat().st_mode & 0o7777, 0o1777)
        self.assertTrue(lock.is_file())

    def test_existing_parent_mode_is_never_changed(self):
        self.umask(0o022)
        for mode in (0o700, 0o755, 0o750, 0o775, 0o777, 0o300):
            with self.subTest(mode=oct(mode)):
                parent = self.path.parent / f"existing-{mode:o}"
                parent.mkdir()
                parent.chmod(mode)
                try:
                    with fk.Lock(parent / "run.lock"):
                        self.assertEqual(parent.stat().st_mode & 0o7777, mode)
                    self.assertEqual(parent.stat().st_mode & 0o7777, mode)
                finally:
                    parent.chmod(0o700)

    def test_safety_check_never_creates_missing_parent(self):
        lock = self.path.parent / "frostkeep" / "frostkeep.lock"
        self.assertFalse(fk.lock_unsafe(lock))
        self.assertFalse(lock.parent.exists())

    def test_keyboard_interrupt_propagates_and_closes_descriptor(self):
        for error in (KeyboardInterrupt(), fk.Interrupted("stop")):
            with self.subTest(error=type(error).__name__):
                self.opened.clear()
                lock = fk.Lock(self.path)
                with patch.object(fk.fcntl, "flock", side_effect=error):
                    with self.assertRaises(type(error)) as caught:
                        lock.__enter__()
                self.assertIs(caught.exception, error)
                self.assertNotIsInstance(caught.exception, fk.LockBusy)
                self.assert_closed(lock)


class ProcessTests(unittest.TestCase):
    RAW_ENV = {"RCLONE_CONFIG_FROSTKEEPRAW_TYPE": "alias", "RCLONE_CONFIG_FROSTKEEPRAW_REMOTE": "raw:synthetic/run"}
    RAW_ARGV = ["rclone", "lsjson", "frostkeepraw:"]

    def test_extra_environment_is_limited_to_the_raw_alias(self):
        filtered = dict(self.RAW_ENV, RCLONE_INCLUDE="/leaf")
        cases = {
            "empty": (self.RAW_ARGV, {}),
            "filter alone": (self.RAW_ARGV, {"RCLONE_INCLUDE": "/leaf"}),
            "type missing": (self.RAW_ARGV, {k: v for k, v in filtered.items() if not k.endswith("_TYPE")}),
            "target missing": (self.RAW_ARGV, {k: v for k, v in filtered.items() if not k.endswith("_REMOTE")}),
            "other rclone key": (self.RAW_ARGV, dict(filtered, RCLONE_CONFIG_PASS="x")),
            "other key": (self.RAW_ARGV, dict(self.RAW_ENV, LD_PRELOAD="x")),
            "wrong type": (self.RAW_ARGV, dict(filtered, RCLONE_CONFIG_FROSTKEEPRAW_TYPE="local")),
            "NUL": (self.RAW_ARGV, dict(filtered, RCLONE_INCLUDE="/le\0af")),
            "not text": (self.RAW_ARGV, dict(filtered, RCLONE_INCLUDE=Path("/leaf"))),
            "other program": (["sh", "frostkeepraw:"], filtered),
            "other rclone path": (["/tmp/rclone", "frostkeepraw:"], filtered),
            "no alias": (["rclone", "lsjson", "archive:"], filtered),
            "alias with a path": (["rclone", "lsjson", "frostkeepraw:other"], filtered),
        }
        for name, (argv, extra_env) in cases.items():
            with self.subTest(name), patch.object(fk.subprocess, "Popen") as popen:
                with self.assertRaisesRegex(ValueError, "extra_env is reserved"):
                    fk.Runner()(argv, extra_env=extra_env)
                popen.assert_not_called()

    def test_inherited_rclone_environment_is_stripped_before_the_raw_alias_is_added(self):
        hostile = {"RCLONE_INCLUDE": "*", "RCLONE_EXCLUDE": "*", "RCLONE_CONFIG_PASS": "x",
                   "RCLONE_CONFIG_FROSTKEEPRAW_TYPE": "local", "RCLONE_CONFIG_FROSTKEEPRAW_REMOTE": "/hostile"}
        with tempfile.TemporaryDirectory() as directory:
            probe = Path(directory) / "rclone"
            probe.write_text(f"#!{sys.executable}\nimport json, os\n"
                             "print(json.dumps({k: v for k, v in os.environ.items() if k.startswith('RCLONE_')}))\n")
            probe.chmod(0o700)
            with patch.dict(os.environ, hostile), patch.object(fk, "SAFE_PATH", directory + ":" + fk.SAFE_PATH):
                for extra_env in (None, self.RAW_ENV, dict(self.RAW_ENV, RCLONE_INCLUDE="/leaf")):
                    with self.subTest(extra_env=extra_env):
                        seen = json.loads(fk.Runner(timeout=30)(self.RAW_ARGV, extra_env=extra_env))
                        self.assertEqual(seen, extra_env or {})

    def test_subprocess_umask_is_scoped_and_private_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second = Path(directory) / "normal", Path(directory) / "dump"
            run = fk.Runner()
            script = "import os,sys;os.mkdir(sys.argv[1])"
            run([sys.executable, "-c", script, str(first)])
            run([sys.executable, "-c", script, str(second)], umask=0o022)
            self.assertEqual(first.stat().st_mode & 0o777, 0o700)
            self.assertEqual(second.stat().st_mode & 0o777, 0o755)

    def test_mapped_root_uid_and_invalid_custom_maps(self):
        self.assertEqual(fk.container_root_uid("unprivileged: 1\n"), 100000)
        self.assertEqual(fk.container_root_uid("unprivileged: 0\n"), 0)
        self.assertEqual(fk.container_root_uid("unprivileged: 1\nlxc.idmap: u 0 165536 65536\n"), 165536)
        for mapping in ("bad", "u 1 165536 65536", "u 0 0 65536", "u 0 165536 0"):
            with self.subTest(mapping=mapping), self.assertRaises(fk.Failure):
                fk.container_root_uid("unprivileged: 1\nlxc.idmap: " + mapping + "\n")

    def test_timeout_kills_command_group(self):
        run = fk.Runner(timeout=1)
        with self.assertRaises(subprocess.TimeoutExpired):
            run([sys.executable, "-c", "import time; time.sleep(30)"])

    def test_signal_handling_stops_child(self):
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / "signal_probe.py"
            script.write_text(
                f"import importlib.util, signal, sys\ns=importlib.util.spec_from_file_location('fk', {str(MODULE)!r})\n"
                "m=importlib.util.module_from_spec(s);s.loader.exec_module(m)\n"
                "def stop(*a): raise m.Interrupted('stop')\n"
                "signal.signal(signal.SIGTERM, stop)\n"
                "try: m.Runner()([sys.executable, '-c', 'import time;time.sleep(30)'])\n"
                "except m.Interrupted: sys.exit(42)\n")
            proc = subprocess.Popen([sys.executable, str(script)])
            try:
                import time
                time.sleep(0.3)
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=20), 42)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.cfg = {"state_dir": str(self.root / "state"), "staging_dir": str(self.root / "staging")}

    def record(self, day=1, **extra):
        return dict(run_id=f"202609{day:02d}T030000Z-abcdef123456", status="complete",
                    started_at=f"2026-09-{day:02d}T03:00:00+00:00",
                    guests=[{"id": 101, "status": "complete"}], **extra)

    def write(self, path, data):
        for parent in reversed(path.parent.parents):
            if self.root in parent.parents or parent == self.root:
                fk.private_dir(parent)
        fk.private_dir(path.parent)
        fk.atomic_json(path, data)

    def history(self, limit=20):
        out = io.StringIO()
        with patch.object(fk, "Runner", side_effect=AssertionError("No subprocesses")), contextlib.redirect_stdout(out):
            self.assertEqual(fk.history(self.cfg, limit), 0)
        return json.loads(out.getvalue())["runs"]

    def test_empty_history_does_not_create_state(self):
        self.assertEqual(self.history(), [])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_order_limit_scope_and_cleanup_survive_staging_removal(self):
        older, newer = self.record(full_scope=True), self.record(2, full_scope=False)
        self.write(self.root / "state/cleanup" / (older["run_id"] + ".json"), {"manifest": older})
        self.write(self.root / "state/latest.json", older)
        newer["status"] = "running"
        newer["guests"].append({"id": 102, "status": "uploading"})
        self.write(self.root / "staging" / newer["run_id"] / "MANIFEST.json", newer)
        rows = self.history()
        self.assertEqual([r["run_id"] for r in rows], [newer["run_id"], older["run_id"]])
        self.assertEqual((rows[0]["completed"], rows[0]["expected"]), (1, 2))
        self.assertFalse(rows[0]["full_scope"])
        self.assertTrue(rows[1]["full_scope"])
        self.assertTrue(rows[1]["local_cleanup_recorded"])
        self.assertEqual(self.history(1), rows[:1])

    def test_legacy_scope_unknown_and_staging_overrides_latest(self):
        data = self.record()
        self.write(self.root / "state/latest.json", dict(data, status="running"))
        self.write(self.root / "staging" / data["run_id"] / "MANIFEST.json", data)
        rows = self.history()
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0]["full_scope"])
        self.assertEqual(rows[0]["recorded_status"], "complete")

    def test_invalid_limits_and_corrupt_records_fail(self):
        for limit in (0, -1, 1001):
            with self.assertRaises(fk.Failure):
                self.history(limit)
        self.write(self.root / "state/latest.json", {"unexpected": "data"})
        with self.assertRaises(fk.Failure):
            self.history()

    def test_symlink_and_public_record_are_rejected(self):
        self.write(self.root / "state/latest.json", self.record())
        path = self.root / "state/latest.json"
        path.chmod(0o644)
        with self.assertRaises(fk.Failure):
            self.history()
        path.chmod(0o600)
        path.rename(path.with_name("target.json"))
        path.symlink_to(path.with_name("target.json"))
        with self.assertRaises(fk.Failure):
            self.history()

    def test_cleanup_record_remains_visible_when_staging_remains(self):
        data = self.record()
        self.write(self.root / "state/cleanup" / (data["run_id"] + ".json"), {"manifest": data})
        self.write(self.root / "staging" / data["run_id"] / "MANIFEST.json", data)
        self.assertTrue(self.history()[0]["local_cleanup_recorded"])

    def test_concurrent_cleanup_keeps_audit_record(self):
        data = self.record()
        self.write(self.root / "state/cleanup" / (data["run_id"] + ".json"), {"manifest": data})
        manifest = self.root / "staging" / data["run_id"] / "MANIFEST.json"
        self.write(manifest, data)
        original = fk.private_file
        def removed(path):
            if path == manifest:
                manifest.unlink()
            return original(path)
        with patch.object(fk, "private_file", side_effect=removed):
            rows = self.history()
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["local_cleanup_recorded"])

    def test_mismatched_run_and_oversized_record_fail(self):
        data = self.record()
        path = self.root / "staging" / self.record(2)["run_id"] / "MANIFEST.json"
        self.write(path, data)
        with self.assertRaises(fk.Failure):
            self.history()
        path.write_bytes(b" " * (fk.MAX_MANIFEST_BYTES * 2 + 1))
        with self.assertRaises(fk.Failure):
            self.history()


if __name__ == "__main__":
    unittest.main()
