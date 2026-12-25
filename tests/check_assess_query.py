#!/usr/bin/env python3
"""Checks tools/assess_query.py: AST safety, routing parity, CLI, bundle fail-closed, and MCP stdio.

Personal project, not for production, as is; not affiliated with the author's employer or Microsoft.
"""
import ast
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "assess_query.py"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "scripts")]

import assess_query
import check_routing
import clouds_scope

FORBIDDEN_IMPORTS = frozenset({
    "urllib",
    "http",
    "socket",
    "ssl",
    "subprocess",
    "ftplib",
    "smtplib",
    "yaml",
    "jsonschema",
})


def _run_cli(*args, isolated=False):
    cmd = [sys.executable]
    if isolated:
        cmd.append("-I")
    cmd.append(str(TOOL))
    cmd.extend(args)
    return subprocess.run(cmd, check=False, cwd=ROOT, capture_output=True, text=True)


def _frame_message(msg: dict) -> bytes:
    body = json.dumps(msg, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _parse_framed_stream(data: bytes) -> list:
    out = []
    pos = 0
    while pos < len(data):
        while pos < len(data) and data[pos:pos + 1] in (b"\r", b"\n"):
            pos += 1
        if pos >= len(data):
            break
        sep = data.find(b"\r\n\r\n", pos)
        if sep == -1:
            raise AssertionError(f"missing header terminator in framed stream at offset {pos}")
        header = data[pos:sep].decode("ascii")
        length = None
        for line in header.splitlines():
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
        if length is None:
            raise AssertionError(f"missing Content-Length header: {header!r}")
        body_start = sep + 4
        body_end = body_start + length
        out.append(json.loads(data[body_start:body_end].decode("utf-8")))
        pos = body_end
    return out


class TestAssessQueryStatic(unittest.TestCase):
    def test_ascii_only_and_no_forbidden_imports(self):
        raw = TOOL.read_bytes()
        self.assertIsNone(next((i for i, b in enumerate(raw) if b > 127), None))
        tree = ast.parse(raw.decode("ascii"), filename=str(TOOL))
        found = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    found.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                found.add(node.module.split(".")[0])
        bad = sorted(found & FORBIDDEN_IMPORTS)
        self.assertEqual(bad, [], f"forbidden imports in tools/assess_query.py: {bad}")

    def test_clouds_resolver_matches_clouds_scope(self):
        ref_default = {"id": "r1"}
        ref_both = {"id": "r2", "clouds": ["commercial", "usgov"]}
        claim_default = {"id": "c1"}
        claim_gov = {"id": "c2", "clouds": ["usgov"]}
        obs_inherit = {"id": "o1", "claim": "ref:r2#c2"}
        obs_expand = {"id": "o2", "claim": "ref:r1#c1", "clouds": ["commercial", "usgov"]}

        self.assertEqual(assess_query.resolve_ref_clouds(ref_default), clouds_scope.resolve_ref_clouds(ref_default))
        self.assertEqual(assess_query.resolve_ref_clouds(ref_both), clouds_scope.resolve_ref_clouds(ref_both))
        self.assertEqual(
            assess_query.resolve_claim_clouds(ref_both, claim_gov),
            clouds_scope.resolve_claim_clouds(ref_both, claim_gov),
        )
        self.assertEqual(
            assess_query.resolve_obs_clouds(obs_inherit, ref_both, claim_gov),
            clouds_scope.resolve_obs_clouds(obs_inherit, ref_both, claim_gov),
        )
        self.assertEqual(assess_query.resolve_obs_clouds(obs_expand, ref_default, claim_default), ())
        self.assertEqual(assess_query.resolve_ref_clouds({"id": "r3", "clouds": []}), ())
        self.assertEqual(assess_query.resolve_ref_clouds({"id": "r4", "clouds": None}), ())


class TestAssessQueryRoutingAndCli(unittest.TestCase):
    def test_stdlib_routing_parser_and_golden_evals_match_check_routing(self):
        import yaml

        yaml_text = (ROOT / "routing.yaml").read_text(encoding="utf-8")
        expected = yaml.safe_load(yaml_text)
        actual = assess_query.parse_routing_yaml(yaml_text)
        self.assertEqual(actual.get("schema"), expected.get("schema"))
        self.assertEqual(len(actual["routes"]), len(expected["routes"]))
        for act_r, exp_r in zip(actual["routes"], expected["routes"]):
            self.assertEqual(act_r["id"], exp_r["id"])
            self.assertEqual(act_r["intent"], exp_r["intent"])
            for key in assess_query.ROUTING_LIST_KEYS:
                self.assertEqual(act_r[key], exp_r.get(key) or [], f"{act_r['id']}.{key}")

        eval_doc = json.loads((ROOT / "evals" / "routing-golden.json").read_text(encoding="utf-8"))
        for case in eval_doc["cases"]:
            q = case["query"]
            ref_match = check_routing.match_route(q, expected)
            got_match, score = assess_query.match_route(q, actual)
            self.assertEqual(got_match["id"] if got_match else None, ref_match["id"] if ref_match else None)
            self.assertEqual(got_match["id"], case["expected_route_id"])
            self.assertGreater(score, 0)

    def test_cli_subcommands_against_repo_root(self):
        r = _run_cli("--json", "route", "rdp shortpath udp")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertTrue(data["matched"])
        self.assertEqual(data["route"]["id"], "network-and-rdp-shortpath")

        r = _run_cli("search", "defender", "--cloud", "usgov", "--limit", "5", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        sdata = json.loads(r.stdout)
        self.assertGreaterEqual(sdata["totalMatches"], 1)
        self.assertLessEqual(len(sdata["results"]), 5)
        for item in sdata["results"]:
            self.assertIn("usgov", item["clouds"])

        r = _run_cli("--json", "search", "session host", "--pillar", "capacity", "--standing", "prior", "--limit", "10")
        self.assertEqual(r.returncode, 0, r.stderr)
        pdata = json.loads(r.stdout)
        self.assertGreaterEqual(pdata["totalMatches"], 1)
        for item in pdata["results"]:
            self.assertIn("capacity", item["pillars"])
            self.assertEqual(item["standing"], "prior")

        r = _run_cli("--json", "claim", "ref:avd-sso#kerberos-server-object")
        self.assertEqual(r.returncode, 0, r.stderr)
        cdata = json.loads(r.stdout)
        self.assertEqual(cdata["type"], "claim")
        self.assertTrue(cdata["url"].startswith("https://"))
        self.assertTrue(cdata["pin"])
        self.assertTrue(cdata["read"])
        self.assertIn("commercial", cdata["clouds"])

        r = _run_cli("--json", "claim", "ref:avd-sso")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["type"], "reference")

        index_doc = json.loads((ROOT / "index.json").read_text(encoding="utf-8"))
        sample_obs = index_doc["observations"][0]["id"]
        sample_gap = index_doc["gaps"][0]["id"]

        r = _run_cli("--json", "claim", f"obs:{sample_obs}")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["type"], "observation")

        r = _run_cli("--json", "claim", f"gap:{sample_gap}")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["type"], "gap")

        r = _run_cli("claim", "ref:does-not-exist#nope")
        self.assertEqual(r.returncode, 1)

        r = _run_cli("--json", "dimension", "compute.vm-size")
        self.assertEqual(r.returncode, 0, r.stderr)
        ddata = json.loads(r.stdout)
        self.assertEqual(ddata["dimension"]["id"], "compute.vm-size")
        self.assertGreaterEqual(len(ddata["resolvedBaselineClaims"]), 1)
        self.assertGreaterEqual(len(ddata["facts"]), 1)
        self.assertGreaterEqual(len(ddata["landingZoneParameters"]), 1)

        r = _run_cli("--json", "endpoints", "--cloud", "azure-public", "--vantage", "browser")
        self.assertEqual(r.returncode, 0, r.stderr)
        edata = json.loads(r.stdout)
        self.assertGreaterEqual(edata["count"], 1)
        for ep in edata["endpoints"]:
            self.assertIn("browser", ep.get("probeFrom") or [])

        r = _run_cli("--json", "endpoints", "--cloud", "azure-usgov")
        self.assertEqual(r.returncode, 0, r.stderr)
        ugdata = json.loads(r.stdout)
        self.assertEqual(ugdata["cloud"], "azure-usgov")
        self.assertGreaterEqual(ugdata["count"], 1)

        r = _run_cli("--json", "observations", "--verdict", "extends")
        self.assertEqual(r.returncode, 0, r.stderr)
        odata = json.loads(r.stdout)
        self.assertGreaterEqual(odata["count"], 1)
        for obs in odata["observations"]:
            self.assertEqual(obs["verdict"], "extends")
            self.assertTrue(obs["clouds"])

        r = _run_cli("search", "rdp", "--limit", "3", isolated=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("Matches:", r.stdout)

    def test_bundle_verify_queries_and_tamper_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "build"
            build = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "bundle" / "build_bundle.py"), "--out", str(out_dir)],
                check=False,
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(build.returncode, 0, build.stdout + build.stderr)
            bundle = out_dir / "bundle"
            manifest_sha = hashlib.sha256((bundle / "datapackage.json").read_bytes()).hexdigest()

            r = _run_cli("--bundle", str(bundle), "verify", isolated=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("RESULT PASS", r.stdout)

            r = _run_cli("--bundle", str(bundle), "--manifest-sha256", manifest_sha, "verify", isolated=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("RESULT PASS", r.stdout)

            r = _run_cli("--bundle", str(bundle), "--manifest-sha256", "0" * 64, "verify", isolated=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("RESULT FAIL", r.stdout)

            for sub_args in (
                ("--json", "search", "shortpath", "--limit", "3"),
                ("--json", "claim", "ref:avd-sso#kerberos-server-object"),
                ("--json", "dimension", "compute.vm-size"),
                ("--json", "endpoints", "--cloud", "azure-public", "--vantage", "device"),
                ("--json", "observations", "--cloud", "commercial"),
            ):
                r = _run_cli("--bundle", str(bundle), *sub_args, isolated=True)
                self.assertEqual(r.returncode, 0, f"{sub_args}: {r.stderr}")

            # routing.json is bundled, so route succeeds cleanly on bundle.
            r = _run_cli("--bundle", str(bundle), "--json", "route", "rdp shortpath", isolated=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            route_data = json.loads(r.stdout)
            self.assertEqual(route_data["route"]["id"], "network-and-rdp-shortpath")

            # Tamper one byte in endpoints.json and confirm fail-closed for verify, query, and MCP.
            ep_path = bundle / "endpoints.json"
            raw = bytearray(ep_path.read_bytes())
            idx = raw.index(b" ")
            raw[idx] = ord("\t")
            ep_path.write_bytes(bytes(raw))

            r = _run_cli("--bundle", str(bundle), "verify", isolated=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("RESULT FAIL", r.stdout)

            r = _run_cli("--bundle", str(bundle), "--json", "search", "rdp", isolated=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("RESULT FAIL", r.stderr)

            init_line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
            mcp_tampered = subprocess.run(
                [sys.executable, "-I", str(TOOL), "--mcp", "--bundle", str(bundle)],
                check=False,
                cwd=ROOT,
                input=init_line.encode("utf-8"),
                capture_output=True,
            )
            self.assertEqual(mcp_tampered.returncode, 1)
            self.assertEqual(mcp_tampered.stdout, b"")
            self.assertIn(b"RESULT FAIL", mcp_tampered.stderr)

            # Restore clean bundle and verify MCP resources/read on bundled routing succeeds.
            raw[idx] = ord(" ")
            ep_path.write_bytes(bytes(raw))
            req = json.dumps({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/read",
                "params": {"uri": "avd-assess://routing"},
            }) + "\n"
            mcp_clean = subprocess.run(
                [sys.executable, "-I", str(TOOL), "--mcp", "--bundle", str(bundle)],
                check=False,
                cwd=ROOT,
                input=req.encode("utf-8"),
                capture_output=True,
            )
            self.assertEqual(mcp_clean.returncode, 0, mcp_clean.stderr)
            resp = json.loads(mcp_clean.stdout.decode("utf-8").strip())
            self.assertIn("result", resp)
            contents = resp["result"]["contents"]
            self.assertEqual(contents[0]["uri"], "avd-assess://routing")
            routing_doc = json.loads(contents[0]["text"])
            self.assertEqual(routing_doc["schema"], "avd-assess-routing/v1")


class TestAssessQueryMcp(unittest.TestCase):
    def _requests(self):
        return [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "assess_route", "arguments": {"query": "rdp shortpath"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "assess_search", "arguments": {"query": "defender", "cloud": "usgov", "limit": 3}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "assess_get_claim", "arguments": {"token": "ref:avd-sso#kerberos-server-object"}}},
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "assess_get_dimension", "arguments": {"id": "compute.vm-size"}}},
            {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "assess_list_endpoints", "arguments": {"cloud": "azure-public", "vantage": "browser"}}},
            {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "assess_list_observations", "arguments": {"verdict": "extends"}}},
            {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "assess_get_claim", "arguments": {"token": "ref:missing#x"}}},
            {"jsonrpc": "2.0", "id": 11, "method": "resources/list"},
            {"jsonrpc": "2.0", "id": 12, "method": "resources/read", "params": {"uri": "avd-assess://index"}},
            {"jsonrpc": "2.0", "id": 13, "method": "resources/read", "params": {"uri": "avd-assess://map"}},
            {"jsonrpc": "2.0", "id": 14, "method": "resources/read", "params": {"uri": "avd-assess://endpoints"}},
            {"jsonrpc": "2.0", "id": 15, "method": "resources/read", "params": {"uri": "avd-assess://routing"}},
            {"jsonrpc": "2.0", "id": 16, "method": "does/not/exist"},
        ]

    def _assert_responses(self, responses):
        by_id = {r["id"]: r for r in responses}
        self.assertEqual(len(responses), 16, "notification must not emit a response")
        self.assertEqual(by_id[1]["result"]["serverInfo"]["name"], "avd-assess-query")
        self.assertEqual(by_id[2]["result"], {})
        tool_names = [t["name"] for t in by_id[3]["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "assess_route",
                "assess_search",
                "assess_get_claim",
                "assess_get_dimension",
                "assess_list_endpoints",
                "assess_list_observations",
            ],
        )
        for tid in (4, 5, 6, 7, 8, 9):
            self.assertFalse(by_id[tid]["result"]["isError"], f"tool call id {tid} errored")
            payload = json.loads(by_id[tid]["result"]["content"][0]["text"])
            self.assertIsInstance(payload, dict)
        self.assertTrue(by_id[10]["result"]["isError"])
        res_uris = [r["uri"] for r in by_id[11]["result"]["resources"]]
        self.assertEqual(
            res_uris,
            [
                "avd-assess://index",
                "avd-assess://map",
                "avd-assess://endpoints",
                "avd-assess://routing",
            ],
        )
        for rid, expected_uri in (
            (12, "avd-assess://index"),
            (13, "avd-assess://map"),
            (14, "avd-assess://endpoints"),
            (15, "avd-assess://routing"),
        ):
            contents = by_id[rid]["result"]["contents"]
            self.assertEqual(contents[0]["uri"], expected_uri)
            self.assertEqual(contents[0]["mimeType"], "application/json")
            self.assertIsInstance(json.loads(contents[0]["text"]), dict)
        self.assertEqual(by_id[16]["error"]["code"], -32601)

    def test_mcp_newline_delimited_subprocess_isolated(self):
        payload = ("\n".join(json.dumps(m, ensure_ascii=True) for m in self._requests()) + "\n").encode("utf-8")
        proc = subprocess.run(
            [sys.executable, "-I", str(TOOL), "--mcp"],
            check=False,
            cwd=ROOT,
            input=payload,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        lines = [ln for ln in proc.stdout.decode("utf-8").splitlines() if ln.strip()]
        responses = [json.loads(ln) for ln in lines]
        self._assert_responses(responses)

    def test_mcp_content_length_framed_subprocess_isolated(self):
        payload = b"".join(_frame_message(m) for m in self._requests())
        proc = subprocess.run(
            [sys.executable, "-I", str(TOOL), "--mcp"],
            check=False,
            cwd=ROOT,
            input=payload,
            capture_output=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        responses = _parse_framed_stream(proc.stdout)
        self._assert_responses(responses)

    def test_mcp_in_memory_roundtrip_handles_parse_error(self):
        in_buf = io.BytesIO(b"not-json\n" + (json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n").encode("utf-8"))
        out_buf = io.BytesIO()
        rc = assess_query.run_mcp_server(ROOT, stdin=in_buf, stdout=out_buf)
        self.assertEqual(rc, 0)
        lines = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
        self.assertEqual(lines[0]["error"]["code"], -32700)
        self.assertEqual(lines[1]["result"], {})


if __name__ == "__main__":
    unittest.main()
