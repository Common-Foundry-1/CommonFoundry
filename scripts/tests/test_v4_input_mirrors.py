"""Real curl/PowerShell transport tests against tiny loopback-only mirrors."""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest


REPO = Path(__file__).resolve().parents[2]
FIXED = "FORGEMATRIX-V4-FIXED-ARTIFACT-RECORD-V1.json"
PART = "V4-MODEL-V2.bank.part01"


class InputMirrorTests(unittest.TestCase):
    def run_case(self, mode: str, *, native: bool = False, bad_record: bool = False):
        with tempfile.TemporaryDirectory(prefix="cmfd-mirror-test-") as temporary:
            root = Path(temporary)
            value = b"authenticated model bytes\n"
            bad = b"x" * len(value)
            record = b"synthetic fixed record\n"
            sha = lambda data: hashlib.sha256(data).hexdigest()
            part = {"name": PART, "bytes": len(value), "sha256": sha(value)}
            model = {"name": "MODEL-V2.bank", "bytes": len(value), "sha256": sha(value)}
            chunks = root / "V4-INPUT-CHUNKS.json"
            chunks.write_text(json.dumps({
                "schema_version": 1, "release": "v0.1.0-rc.1",
                "files": [{**model, "relative_path": "MODEL-V2.bank", "roles": ["node"], "parts": [part]}],
            }), encoding="utf-8")
            inputs = root / "production-v4-rcnet-1-inputs.json"
            # The real catalog contains eight entries even for a node-only
            # preparation. Miner-only files are not requested in this test.
            entries = [model, {"name": FIXED, "bytes": len(record), "sha256": sha(record)}]
            for bank in range(3):
                for suffix in ("row-major.codeword", "tree"):
                    entries.append({"name": f"FORGEMATRIX-V4-FIXED-BANK-{bank}.{suffix}",
                                    "bytes": 1, "sha256": sha(b"x")})
            inputs.write_text(json.dumps({
                "schema_version": 1, "network": "CommonFoundry RCNet-1",
                "total_bytes": sum(entry["bytes"] for entry in entries),
                "files": entries,
            }), encoding="utf-8")
            (root / FIXED).write_bytes(b"altered record" if bad_record else record)
            destination = root / "prepared inputs"
            if mode == "resume":
                (destination / ".parts").mkdir(parents=True)
                (destination / ".parts" / (PART + ".download")).write_bytes(b"xx")
            requests = []

            class Handler(BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_GET(self):
                    range_header = self.headers.get("Range")
                    requests.append((self.path, range_header))
                    primary = self.path.startswith("/primary/")
                    if primary and mode == "resume":
                        self.send_error(404)
                        return
                    body = bad if mode == "bad" or (primary and mode == "corrupt") else value
                    offset = int(range_header.removeprefix("bytes=").split("-", 1)[0]) if range_header else 0
                    self.send_response(206 if range_header else 200)
                    self.send_header("Content-Length", str(len(body) - offset))
                    if range_header:
                        self.send_header("Content-Range", f"bytes {offset}-{len(body)-1}/{len(body)}")
                    self.end_headers()
                    self.wfile.write(body[offset:])

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.daemon_threads = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_port}"
            if native:
                script = root / "PREPARE-V4-INPUTS.ps1"
                shutil.copyfile(REPO / "packaging/production-v4-testnet/windows/PREPARE-V4-INPUTS.ps1", script)
                command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script),
                           "-Role", "Node", "-Destination", str(destination), "-DownloadConcurrency", "1",
                           "-ReleaseBase", base + "/primary", "-FallbackReleaseBase", base + "/fallback"]
            else:
                command = [sys.executable, str(REPO / "scripts/production-v4-inputs.py"),
                           "--chunk-manifest", str(chunks), "--input-manifest", str(inputs),
                           "--fixed-record", str(root / FIXED), "--destination", str(destination),
                           "--role", "node", "--download-concurrency", "1",
                           "--release-base", base + "/primary", "--fallback-release-base", base + "/fallback"]
            environment = os.environ.copy()
            environment["NO_PROXY"] = environment["no_proxy"] = "127.0.0.1,localhost"
            if native:
                # Model a fresh Windows PowerShell process, not a Python child
                # inheriting incompatible PowerShell 7 module locations.
                for key in list(environment):
                    if key.casefold() == "psmodulepath":
                        environment.pop(key)
            try:
                result = subprocess.run(command, capture_output=True, text=True, env=environment, timeout=90)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)
            if bad_record or mode == "bad":
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse((destination / "MODEL-V2.bank").exists())
            else:
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual((destination / "MODEL-V2.bank").read_bytes(), value)
                self.assertEqual((destination / "fixed" / FIXED).read_bytes(), record)
            if bad_record:
                self.assertIn("Bundled fixed artifact record failed authentication", result.stderr)
                self.assertEqual(requests, [])
            elif mode == "resume":
                self.assertEqual(requests, [("/primary/" + PART, "bytes=2-"),
                                            ("/fallback/" + PART, "bytes=2-"),
                                            ("/fallback/" + PART, None)])
            else:
                self.assertEqual(requests, [("/primary/" + PART, None), ("/fallback/" + PART, None)])
            self.assertFalse((destination / ".parts" / (PART + ".download")).exists())

    def test_python_corrupt_primary_uses_authenticated_mirror(self):
        self.run_case("corrupt")

    def test_python_poisoned_resume_retries_mirror_from_zero(self):
        self.run_case("resume")

    def test_python_all_bad_mirrors_never_publish(self):
        self.run_case("bad")

    @unittest.skipUnless(os.name == "nt", "native Windows PowerShell path")
    def test_windows_corrupt_primary_uses_authenticated_mirror(self):
        self.run_case("corrupt", native=True)

    @unittest.skipUnless(os.name == "nt", "native Windows PowerShell path")
    def test_windows_poisoned_resume_retries_mirror_from_zero(self):
        self.run_case("resume", native=True)

    @unittest.skipUnless(os.name == "nt", "native Windows PowerShell path")
    def test_windows_all_bad_mirrors_never_publish(self):
        self.run_case("bad", native=True)

    @unittest.skipUnless(os.name == "nt", "native Windows PowerShell path")
    def test_windows_bad_fixed_record_fails_before_network_download(self):
        self.run_case("corrupt", native=True, bad_record=True)


class LocalSourceTests(unittest.TestCase):
    """CMFD_LOCAL_SOURCE against one loopback server: /lan is the local source, /site the download site."""

    native = False
    TREE = "FORGEMATRIX-V4-FIXED-BANK-0.tree"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cmfd-local-source-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.destination = self.root / "prepared inputs"
        sha = lambda data: hashlib.sha256(data).hexdigest()
        self.bank, self.tree, record = b"first half|second half", b"tree bytes", b"synthetic fixed record\n"
        middle = len(self.bank) // 2
        self.parts = {"V4-MODEL-V2.bank.part01": self.bank[:middle], "V4-MODEL-V2.bank.part02": self.bank[middle:]}
        parts = [{"name": name, "bytes": len(data), "sha256": sha(data)} for name, data in self.parts.items()]
        self.parts["V4-FIXED-BANK-0.tree"] = self.tree
        bank = {"name": "MODEL-V2.bank", "bytes": len(self.bank), "sha256": sha(self.bank)}
        tree = {"name": self.TREE, "bytes": len(self.tree), "sha256": sha(self.tree)}
        entries = [bank, tree, {"name": FIXED, "bytes": len(record), "sha256": sha(record)}]
        for name in [f"FORGEMATRIX-V4-FIXED-BANK-{index}.row-major.codeword" for index in range(3)] + [
                f"FORGEMATRIX-V4-FIXED-BANK-{index}.tree" for index in (1, 2)]:
            entries.append({"name": name, "bytes": 1, "sha256": sha(b"x")})
        (self.root / "V4-INPUT-CHUNKS.json").write_text(json.dumps({
            "schema_version": 1, "release": "v0.1.0-rc.1", "files": [
                {**bank, "relative_path": "MODEL-V2.bank", "roles": ["node", "pool-miner"], "parts": parts},
                {**tree, "relative_path": "fixed/" + self.TREE, "roles": ["pool-miner"],
                 "parts": [{"name": "V4-FIXED-BANK-0.tree", "bytes": len(self.tree), "sha256": sha(self.tree)}]}],
        }), encoding="utf-8")
        (self.root / "production-v4-rcnet-1-inputs.json").write_text(json.dumps({
            "schema_version": 1, "network": "CommonFoundry RCNet-1",
            "total_bytes": sum(entry["bytes"] for entry in entries), "files": entries}), encoding="utf-8")
        (self.root / FIXED).write_bytes(record)
        self.site = {"/site/" + name: data for name, data in self.parts.items()}
        self.requests = []
        self.cut_off = set()
        test = self

        class Handler(BaseHTTPRequestHandler):
            """Like `python3 -m http.server`: byte ranges are ignored."""
            def log_message(self, *_args):
                pass

            def do_GET(self):
                test.requests.append(self.path)
                body = test.files.get(self.path)
                if body is None:
                    return self.send_error(404)
                self.send_response(200)
                self.send_header("Content-Length", str(len(body) + (9 if self.path in test.cut_off else 0)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def prepare(self, lan, *, local=None, role="node", proxied=False):
        """Runs the real script with `lan` (path to bytes) on the local source; returns its result."""
        self.files = {**self.site, **{"/lan/" + path: data for path, data in lan.items()}}
        if self.native:
            script = self.root / "PREPARE-V4-INPUTS.ps1"
            shutil.copyfile(REPO / "packaging/production-v4-testnet/windows/PREPARE-V4-INPUTS.ps1", script)
            # START-RUNTIME.ps1 ends with the last exit code, so the script must not leave one of its own.
            caller = self.root / "caller.ps1"
            caller.write_text(f"""cmd.exe /c exit 0
& '{script}' -Role {"Node" if role == "node" else "PoolMiner"} -Destination '{self.destination}' `
    -ReleaseBase '{self.base}/site' -FallbackReleaseBase '{self.base}/fallback'
exit $LASTEXITCODE
""", encoding="utf-8")
            command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(caller)]
        else:
            command = [sys.executable, str(REPO / "scripts/production-v4-inputs.py"),
                       "--chunk-manifest", str(self.root / "V4-INPUT-CHUNKS.json"),
                       "--input-manifest", str(self.root / "production-v4-rcnet-1-inputs.json"),
                       "--fixed-record", str(self.root / FIXED), "--destination", str(self.destination), "--role", role,
                       "--release-base", self.base + "/site", "--fallback-release-base", self.base + "/fallback"]
        environment = {key: value for key, value in os.environ.items() if key.casefold() != "psmodulepath"}
        # The local source must be asked directly, whatever proxy is set.
        environment["http_proxy"] = "http://127.0.0.1:9"
        environment["NO_PROXY"] = environment["no_proxy"] = "localhost" if proxied else "127.0.0.1"
        environment["CMFD_LOCAL_SOURCE"] = self.base + "/lan" if local is None else local
        return subprocess.run(command, capture_output=True, text=True, env=environment, timeout=90)

    def assert_prepared(self, result):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.destination / "MODEL-V2.bank").read_bytes(), self.bank)
        self.assertEqual(list((self.destination / ".parts").iterdir()), [])
        self.assertFalse((self.destination / "MODEL-V2.bank.partial").exists())

    def test_whole_files_of_another_miner_are_enough(self):
        result = self.prepare({"MODEL-V2.bank": self.bank, "fixed/" + self.TREE: self.tree}, role="pool-miner")
        self.assert_prepared(result)
        self.assertEqual((self.destination / "fixed" / self.TREE).read_bytes(), self.tree)
        self.assertEqual(self.requests, ["/lan/MODEL-V2.bank", "/lan/fixed/" + self.TREE])

    def test_a_proxy_is_not_used_for_the_local_source(self):
        self.assert_prepared(self.prepare({"MODEL-V2.bank": self.bank}, proxied=True))

    def test_download_parts_on_the_local_source_are_used(self):
        self.assert_prepared(self.prepare(self.parts))
        self.assertEqual(self.requests[0], "/lan/MODEL-V2.bank")
        self.assertEqual(sorted(self.requests[1:]), ["/lan/V4-MODEL-V2.bank.part01", "/lan/V4-MODEL-V2.bank.part02"])

    def test_wrong_or_missing_local_files_fall_back_to_the_download_site(self):
        for lan in ({"MODEL-V2.bank": b"x" * len(self.bank)}, {"MODEL-V2.bank": self.bank[:-1]}, {},
                    {name: b"x" * len(data) for name, data in self.parts.items()}):
            with self.subTest(lan=lan):
                shutil.rmtree(self.destination, ignore_errors=True)
                self.requests.clear()
                self.assert_prepared(self.prepare(lan))
                self.assertIn("/site/V4-MODEL-V2.bank.part01", self.requests)

    def test_a_local_source_that_is_down_is_asked_once(self):
        result = self.prepare({}, local="http://127.0.0.1:1")
        self.assert_prepared(result)
        self.assertIn("local source", result.stdout)
        self.assertEqual(sorted(self.requests), ["/site/V4-MODEL-V2.bank.part01", "/site/V4-MODEL-V2.bank.part02"])

    def test_an_interrupted_download_is_replaced_and_cleaned_up(self):
        parts = self.destination / ".parts"
        parts.mkdir(parents=True)
        (parts / "V4-MODEL-V2.bank.part01").write_bytes(self.parts["V4-MODEL-V2.bank.part01"])
        (parts / "V4-MODEL-V2.bank.part02.download").write_bytes(b"sec")
        self.assert_prepared(self.prepare({"MODEL-V2.bank": self.bank}))
        self.assertEqual(self.requests, ["/lan/MODEL-V2.bank"])

    def test_interrupted_parts_are_taken_whole_from_the_local_source(self):
        parts = self.destination / ".parts"
        parts.mkdir(parents=True)
        for name in ("V4-MODEL-V2.bank.part01", "V4-MODEL-V2.bank.part02"):
            (parts / (name + ".download")).write_bytes(self.parts[name][:3])
        self.assert_prepared(self.prepare(self.parts))
        self.assertFalse([path for path in self.requests if path.startswith("/site/")])

    def test_a_cut_off_local_part_does_not_block_the_download_site(self):
        name = "V4-MODEL-V2.bank.part01"
        self.cut_off.add("/lan/" + name)
        self.assert_prepared(self.prepare({**self.parts, name: b"x" * 40}))
        self.assertIn("/site/" + name, self.requests)

    def test_a_prepared_file_asks_no_one(self):
        self.destination.mkdir()
        (self.destination / "MODEL-V2.bank").write_bytes(self.bank)
        self.assert_prepared(self.prepare({"MODEL-V2.bank": self.bank}))
        self.assertEqual(self.requests, [])

    def test_a_setting_that_is_not_a_web_address_is_refused(self):
        for local in ("192.168.1.50:8090", "file:///etc", "\\\\nas\\share", "http://"):
            with self.subTest(local=local):
                shutil.rmtree(self.destination, ignore_errors=True)
                self.requests.clear()
                result = self.prepare({}, local=local)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("http://", result.stderr)
                self.assertEqual(self.requests, [])


@unittest.skipUnless(os.name == "nt", "native Windows PowerShell path")
class WindowsLocalSourceTests(LocalSourceTests):
    native = True


if __name__ == "__main__":
    unittest.main()
