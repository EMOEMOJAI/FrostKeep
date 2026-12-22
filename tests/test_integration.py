"""Real local rclone integration; synthetic data and loopback only, no real credentials."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

import test_frostkeep as fixtures

fk = fixtures.fk


@unittest.skipUnless(shutil.which("rclone"), "Install rclone to run local encryption integration")
class CryptIntegration(unittest.TestCase):
    def test_real_encryption_names_round_trip_and_corruption(self):
        binary = shutil.which("rclone")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "rclone.conf"
            env = {k: v for k, v in os.environ.items() if not k.startswith("RCLONE_")}
            secret = subprocess.check_output([binary, "obscure", uuid.uuid4().hex], text=True).strip()
            config.write_text(f"[archive]\ntype = crypt\nremote = {root / 'encrypted'}\npassword = {secret}\nfilename_encryption = standard\ndirectory_name_encryption = true\n")
            config.chmod(0o600)
            def run(*args):
                return subprocess.run([binary, "--config", str(config), *map(str, args)],
                                      capture_output=True, env=env, check=True, timeout=30)
            source = root / "fixture.bin"
            source.write_bytes(os.urandom(150000))
            run("copyto", source, "archive:run/fixture.bin", "--immutable")
            encoded = json.loads(run("backend", "encode", "archive:", "run/fixture.bin", "--json").stdout)[0]
            encrypted = root / "encrypted" / encoded
            self.assertTrue(encrypted.is_file())
            self.assertNotIn("fixture", encoded)
            self.assertNotEqual(encrypted.read_bytes(), source.read_bytes())
            listing = json.loads(run("lsjson", "archive:run/fixture.bin", "--stat").stdout)
            self.assertEqual(listing["Size"], source.stat().st_size)
            downloaded = root / "download.bin"
            run("copyto", "archive:run/fixture.bin", downloaded)
            self.assertEqual(hashlib.sha256(downloaded.read_bytes()).digest(), hashlib.sha256(source.read_bytes()).digest())
            damaged = bytearray(encrypted.read_bytes())
            damaged[-1] ^= 0xFF
            encrypted.write_bytes(damaged)
            with self.assertRaises(subprocess.CalledProcessError):
                run("copyto", "archive:run/fixture.bin", root / "corrupt.bin", "--retries", "1", "--low-level-retries", "1")


@unittest.skipUnless(shutil.which("rclone"), "Install rclone to run local raw alias integration")
class RawAliasIntegration(unittest.TestCase):
    """The real Runner and rclone, reached only through the environment-defined alias."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.encrypted = self.root / "bucket"
        self.config = self.root / "rclone.conf"
        self.binary = shutil.which("rclone")
        self.obscured = subprocess.check_output([self.binary, "obscure", "public-synthetic-encoding-fixture"], text=True).strip()
        # Find a Homebrew or CI rclone without loosening Runner's exact argv[0] check.
        safe_path = patch.object(fk, "SAFE_PATH", str(Path(self.binary).parent) + ":" + fk.SAFE_PATH)
        safe_path.start()
        self.addCleanup(safe_path.stop)
        decoy = self.root / "decoy"
        decoy.mkdir()
        (decoy / "decoy.bin").write_bytes(b"decoy")
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("RCLONE_", "AWS_"))}
        environment = patch.dict(os.environ, dict(
            clean, RCLONE_INCLUDE="*", RCLONE_EXCLUDE="*", RCLONE_CONFIG_FROSTKEEPRAW_TYPE="local",
            RCLONE_CONFIG_FROSTKEEPRAW_REMOTE=str(decoy)), clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        self.calls = []
        process = fk.Runner(timeout=30)
        def run(argv, **kwargs):
            self.calls.append([str(a) for a in argv])
            return process(argv, **kwargs)
        self.restore = fk.Restore(dict(fk.DEFAULTS, rclone_config=str(self.config)), run)
        self.rclone = self.restore.rclone

    def write_config(self, remote, encoding, extra=""):
        self.config.write_text(f"[archive]\ntype = crypt\nremote = {remote}\npassword = {self.obscured}\n"
                               f"filename_encryption = standard\ndirectory_name_encryption = true\nfilename_encoding = {encoding}\n{extra}")
        self.config.chmod(0o600)

    def populate(self, name):
        """Store the selected object, two siblings and a nested object with the same leaf."""
        source = self.root / "source.bin"
        source.write_bytes(b"synthetic")
        for path in (name, "sibling-1.bin", "sibling-2.bin", "nested/" + name):
            self.rclone.call("copyto", str(source), "archive:run/" + path, capture=False)

    def hyphen_name(self):
        names = [f"payload-{i}.bin" for i in range(1000)]
        encoded = self.rclone.json("backend", "encode", "archive:", *names)
        return next(name for name, value in zip(names, encoded) if value.startswith("-"))

    def test_raw_call_selects_exactly_one_file_despite_hostile_environment(self):
        for encoding in ("base64", "base32768"):
            with self.subTest(encoding=encoding):
                encrypted = self.encrypted / encoding
                self.write_config(encrypted, encoding)
                name = self.hyphen_name() if encoding == "base64" else "payload-279.bin"
                self.populate(name)
                with patch.object(self.rclone, "encryption", return_value=str(encrypted)):
                    parent, leaf = self.rclone.raw_object("run/" + name).rsplit("/", 1)
                self.assertTrue(leaf.startswith("-") if encoding == "base64" else not leaf.isascii())
                self.calls.clear()
                listing = ("lsjson", "frostkeepraw:", "--recursive", "--files-only")
                rows = self.rclone.raw_call(parent, leaf, *listing)
                self.assertEqual([row["Path"] for row in rows], [leaf])
                everything = [row["Path"] for row in self.rclone.raw_call(parent, None, *listing)]
                self.assertEqual(len(everything), 4)
                self.assertEqual(sum(path.endswith("/" + leaf) for path in everything), 1)
                self.assertEqual(self.rclone.raw_call(parent, "absent", *listing), [])
                self.assertEqual(self.calls, [["rclone", "--config", str(self.config), *listing]] * 3)

    @contextlib.contextmanager
    def loopback_s3(self):
        log = self.root / "server.log"
        empty = self.root / "server.conf"
        empty.write_text("")
        env = {k: v for k, v in os.environ.items() if not k.startswith("RCLONE_")}
        with log.open("wb") as stream:
            server = subprocess.Popen([self.binary, "--config", str(empty), "serve", "s3", "-v", "--addr", "127.0.0.1:0",
                                       "--auth-key", "synthetic,synthetic-secret", str(self.root / "served")],
                                      stdin=subprocess.DEVNULL, stdout=stream, stderr=stream, env=env)
        try:
            deadline = time.monotonic() + 15
            while not (match := re.search(r"http://127\.0\.0\.1:[1-9][0-9]*", log.read_text())):
                if server.poll() is not None or time.monotonic() > deadline:
                    self.fail("Loopback S3 server did not start: " + log.read_text())
                time.sleep(0.05)
            yield match[0]
        finally:
            server.kill()
            server.wait()

    def test_loopback_s3_commands_select_one_object_through_the_alias(self):
        # Standard objects only: rclone reports them as not archived, so no
        # retrieval is ever submitted, even to this local server.
        self.write_config(self.root / "served/synthetic-bucket/archives", "base64")
        name = self.hyphen_name()
        self.populate(name)
        with self.loopback_s3() as endpoint:
            self.write_config("raw:synthetic-bucket/archives", "base64",
                              f"[raw]\ntype = s3\nprovider = AWS\nregion = us-east-1\nendpoint = {endpoint}\nforce_path_style = true\n"
                              "access_key_id = synthetic\nsecret_access_key = synthetic-secret\n")
            parent, leaf = self.rclone.raw_object("run/" + name).rsplit("/", 1)
            command = ("backend", "restore", "frostkeepraw:", "-o", "priority=Bulk", "-o", "lifetime=1")
            self.assertEqual(self.rclone.raw_call(parent, leaf, *command, "--dry-run"), [{"Remote": leaf, "Status": "OK"}])
            self.assertEqual(len(self.rclone.raw_call(parent, None, *command, "--dry-run")), 4)
            rows = self.rclone.raw_call(parent, leaf, *command)
            self.assertEqual([row["Remote"] for row in rows], [leaf])
            self.assertRegex(rows[0]["Status"], "^Not GLACIER")

            entry = {"path": name, "size": 9, "tier": "DEEP_ARCHIVE"}
            self.calls.clear()
            with patch.object(self.restore, "entry", return_value=entry), \
                 contextlib.redirect_stdout(io.StringIO()) as output:
                self.restore.retrieval_status("run", name)
                status = json.loads(output.getvalue())
                with self.assertRaisesRegex(fk.Failure, "not confirmed for exactly one object"):
                    self.restore.request("run", name, execute=True)
            self.assertEqual(status["Remote"], leaf)
            self.assertIsNone(status["RestoreStatus"])
            self.assertEqual([call[3:5] for call in self.calls if "frostkeepraw:" in call],
                             [["backend", "restore-status"], ["lsjson", "frostkeepraw:"],
                              ["backend", "restore"], ["backend", "restore"]])
            for argument in (a for call in self.calls for a in call):
                for private in ("synthetic-bucket", leaf, Path(parent).name):
                    self.assertNotIn(private, argument)
