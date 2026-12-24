#!/usr/bin/env python3
"""Aegis script tests: run the scan and the probe on the test projects and compare
the results with the expected findings saved in tests/expected/.

Run from the repo root:
  python tests/run_tests.py             # check against the expected results
  python tests/run_tests.py --update    # after a change you meant: save the new results

Exit code 1 when any result differs from what is expected. A finding that is new or
missing means a rule changed. If that was on purpose, run with --update and explain
the change in the commit message or pull request, as CONTRIBUTING.md asks.
"""
import argparse
import importlib.util
import json
import os
import socket
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS = ROOT / "tests"
EXPECTED = TESTS / "expected"
FIXTURES = TESTS / "fixtures"
SCAN = ROOT / "scripts" / "aegis_scan.py"
PROBE = ROOT / "scripts" / "aegis_probe.py"
# -I keeps the test projects from loading code, -X utf8 keeps output the same on every OS.
PY = [sys.executable, "-I", "-X", "utf8"]

SCAN_TARGETS = ["laravel-vuln", "next-vuln", "next-clean", "laravel-clean", "laravel-edge", "node-vuln", "node-clean",
                "py-vuln", "py-clean", "py-flask", "wp-vuln", "wp-clean",
                "more-vuln", "more-clean", "pay-vuln", "pay-clean"]
# The two test sites keep these names (and their tests/expected/ files) even when they run on other ports.
PROBE_PORTS = [8801, 8802]
# Targets that must also pass a Medium threshold (exit code 0): the clean and edge-case projects.
# laravel-edge holds probably-safe code, so it may show Low leads but never Medium or High.
MUST_PASS = {"scan-laravel-clean": "medium", "scan-next-clean": "medium", "scan-laravel-edge": "medium",
             "scan-node-clean": "medium",
             "scan-py-clean": "medium", "scan-py-flask": "medium", "scan-wp-clean": "medium", "scan-more-clean": "medium",
             "scan-pay-clean": "medium",
             "probe-8802": "medium"}
ORDER = ["high", "medium", "low", "info"]
# 8801 also serves a fake Supabase API, so the anonymous row-count check runs there.
PROBE_EXTRA = {8801: ["--supabase-url", "http://127.0.0.1:{port}", "--anon-key", "test-anon-key",
                      "--tables", "expenses,profiles,admin_config,ghost_table"]}


def run(cmd, env=None):
    r = subprocess.run(cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       encoding="utf-8", errors="replace", env=env)
    return r.returncode, r.stdout


def port_open(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def free_ports(count):
    """Ask the OS for unused local ports. The sockets stay open together so the ports differ."""
    socks = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in range(count)]
    try:
        for s in socks:
            s.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


def start_probe_servers():
    """Start the two test sites from tests/probe_server.py in this process and return (servers, ports).
    A copy already running on the default ports is reused (servers is then None). If only one
    default port is taken (by another program), the test sites run on two free ports instead."""
    busy = [port_open(p) for p in PROBE_PORTS]
    if all(busy):
        return None, list(PROBE_PORTS)
    ports = free_ports(2) if any(busy) else list(PROBE_PORTS)
    spec = importlib.util.spec_from_file_location("aegis_test_probe_server", str(TESTS / "probe_server.py"))
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
        servers = module.start(ports[0], ports[1])
    except Exception as e:
        raise RuntimeError("could not start the test sites on ports %d and %d: %s: %s"
                           % (ports[0], ports[1], type(e).__name__, e))
    deadline = time.time() + 10
    while not all(port_open(p) for p in ports):
        if time.time() > deadline:
            stop_probe_servers(servers)
            raise RuntimeError("the test sites on ports %d and %d did not answer within 10 seconds" % tuple(ports))
        time.sleep(0.1)
    return servers, ports


def stop_probe_servers(servers):
    for s in servers or []:
        s.shutdown()
        s.server_close()


def scan_item(f):
    return {"severity": f["severity"], "rule": f["rule"], "file": f.get("file") or "", "line": f.get("line") or 0}


def probe_item(f):
    return {"severity": f["severity"], "rule": f["rule"]}


def key(item):
    return tuple(item[k] for k in ("severity", "rule", "file", "line") if k in item)


def sort_items(items):
    return sorted(items, key=lambda i: (ORDER.index(i["severity"]),) + key(i)[1:])


def summary(items):
    c = Counter(i["severity"] for i in items)
    parts = ["%d %s" % (c[s], s) for s in ORDER if c[s]]
    return ", ".join(parts) if parts else "0 findings"


def describe(item):
    where = ""
    if item.get("file"):
        where = "  " + item["file"] + (":%d" % item["line"] if item.get("line") else "")
    return "%-6s %s%s" % (item["severity"], item["rule"], where)


def collect(name, cmd, to_item, env=None):
    """Run one target. Returns (items, problem) where problem is None or a message."""
    fail_on = MUST_PASS.get(name, "none")
    code, out = run(cmd + ["--format", "json", "--fail-on", fail_on], env)
    try:
        data = json.loads(out)
    except ValueError:
        return None, "the script did not print JSON (exit code %d):\n%s" % (code, out.strip()[:800])
    items = [to_item(f) for f in data.get("findings", [])]
    # The .aegisignore summary is checked too: what it hid, and which lines expired, matched nothing, or were invalid.
    ig = data.get("ignore") or {}
    for f in ig.get("hidden", []):
        items.append({"severity": "info", "rule": "ignore.hidden:" + f["rule"], "file": f.get("file") or "",
                      "line": f.get("line") or 0})
    for kind in ("expired", "unused", "invalid"):
        for line in ig.get(kind, []):
            items.append({"severity": "info", "rule": "ignore." + kind, "file": ig.get("file", ""), "line": line})
    items = sort_items(items)
    if fail_on != "none" and code != 0:
        return items, "exit code %d with --fail-on %s, expected 0" % (code, fail_on)
    if code not in (0, 1):
        return items, "exit code %d" % code
    return items, None


def compare(name, items, problem, update):
    path = EXPECTED / (name + ".json")
    label = name.replace("-", " ", 1)
    if items is None:
        print("FAIL  %-22s %s" % (label, problem))
        return False
    old = None
    if path.exists():
        old = json.loads(path.read_text(encoding="utf-8"))["findings"]
    if update:
        EXPECTED.mkdir(exist_ok=True)
        path.write_text(json.dumps({"target": label, "summary": summary(items), "findings": items},
                                   indent=2) + "\n", encoding="utf-8")
    if old is None:
        status = "SAVED" if update else "FAIL "
        note = summary(items) + ("" if update else " (no expected results yet, run with --update)")
        print("%s %-22s %s" % (status, label, note))
        return update and problem is None
    want, got = Counter(key(i) for i in old), Counter(key(i) for i in items)
    missing = sorted((want - got).elements())
    new = sorted((got - want).elements())
    same = not missing and not new
    if same and problem is None:
        print("PASS  %-22s %s" % (label, summary(items)))
        return True
    status = "SAVED" if update else "FAIL "
    print("%s %-22s expected %s, got %s" % (status, label, summary(old), summary(items)))
    fields = ("severity", "rule", "file", "line")
    for k in missing:
        print("        missing: " + describe(dict(zip(fields, k))))
    for k in new:
        print("        new:     " + describe(dict(zip(fields, k))))
    if problem:
        print("        problem: " + problem)
    return update and problem is None


def check_sarif(target):
    """The SARIF output must be valid enough for GitHub code scanning and match the JSON findings."""
    path = str(FIXTURES / target)
    code, out = run(PY + [str(SCAN), "--path", path, "--max-per-rule", "100000", "--format", "sarif", "--fail-on", "none"])
    _, js = run(PY + [str(SCAN), "--path", path, "--max-per-rule", "100000", "--format", "json", "--fail-on", "none"])
    problems = []
    try:
        sarif, findings = json.loads(out), json.loads(js)["findings"]
        run0 = sarif["runs"][0]
        rules = run0["tool"]["driver"]["rules"]
        ids = [r["id"] for r in rules]
        if sarif.get("version") != "2.1.0":
            problems.append("version is not 2.1.0")
        if len(run0["results"]) != len([f for f in findings if f.get("file")]):
            problems.append("%d results for %d findings with a file" % (len(run0["results"]), len(findings)))
        for r in rules:
            score = float(r["properties"]["security-severity"])
            if not (0.1 <= score <= 10.0) or "security" not in r["properties"]["tags"]:
                problems.append("rule %s has a bad security-severity or tags" % r["id"])
        for res in run0["results"]:
            loc = res["locations"][0]["physicalLocation"]
            if res["ruleId"] not in ids or ids[res["ruleIndex"]] != res["ruleId"]:
                problems.append("result points at a missing rule: " + res["ruleId"])
            if res["level"] not in ("error", "warning", "note") or loc["region"]["startLine"] < 1:
                problems.append("bad level or line in " + res["ruleId"])
            if not loc["artifactLocation"]["uri"] or loc["artifactLocation"]["uri"].startswith(("/", "file:")):
                problems.append("uri must be relative: " + loc["artifactLocation"]["uri"])
    except (ValueError, KeyError, IndexError, TypeError) as e:
        problems.append("not valid SARIF: %r" % e)
    label = "sarif " + target
    if problems:
        print("FAIL  %-22s %s" % (label, "; ".join(sorted(set(problems))[:5])))
        return False
    print("PASS  %-22s %d results, %d rules" % (label, len(run0["results"]), len(rules)))
    return True


def main():
    ap = argparse.ArgumentParser(description="Aegis script tests.")
    ap.add_argument("--update", action="store_true", help="save the current results as the expected results")
    ap.add_argument("--skip-probe", action="store_true", help="only test the scan")
    args = ap.parse_args()

    print("Building the test projects...")
    code, out = run(PY + [str(TESTS / "make_fixtures.py")])
    if code != 0:
        print("make_fixtures.py failed:\n" + out)
        return 1

    results = []
    for target in SCAN_TARGETS:
        name = "scan-" + target
        cmd = PY + [str(SCAN), "--path", str(FIXTURES / target), "--max-per-rule", "100000"]
        items, problem = collect(name, cmd, scan_item)
        results.append(compare(name, items, problem, args.update))

    # Accepted risks: laravel-vuln with an ignore file that hides, expires, misses, and has bad lines.
    cmd = PY + [str(SCAN), "--path", str(FIXTURES / "laravel-vuln"), "--max-per-rule", "100000",
                "--ignore-file", str(FIXTURES / "laravel-vuln.aegisignore")]
    items, problem = collect("scan-ignore", cmd, scan_item)
    results.append(compare("scan-ignore", items, problem, args.update))
    # --audit with fake composer and npm commands first on PATH, so it needs no network.
    # It keeps the normal 15-per-rule limit, which used to hide packages behind one noisy package.
    env = dict(os.environ, PATH=str(FIXTURES / "fake-bin") + os.pathsep + os.environ.get("PATH", ""))
    cmd = PY + [str(SCAN), "--path", str(FIXTURES / "audit-fake"), "--audit"]
    items, problem = collect("scan-audit", cmd, scan_item, env)
    results.append(compare("scan-audit", items, problem, args.update))
    results.append(check_sarif("next-vuln"))
    results.append(check_sarif("laravel-vuln"))

    if not args.skip_probe:
        try:
            server, ports = start_probe_servers()
        except RuntimeError as e:
            print("FAIL  probe                  " + str(e))
            return 1
        try:
            for label, port in zip(PROBE_PORTS, ports):
                name = "probe-%d" % label
                extra = [a.replace("{port}", str(port)) for a in PROBE_EXTRA.get(label, [])]
                cmd = PY + [str(PROBE), "http://127.0.0.1:%d" % port, "--timeout", "5"] + extra
                items, problem = collect(name, cmd, probe_item)
                results.append(compare(name, items, problem, args.update))
        finally:
            stop_probe_servers(server)

    print()
    failed = results.count(False)
    if args.update:
        print("Expected results saved in tests/expected/. Review the changes before you commit.")
        return 1 if failed else 0
    if failed:
        print("%d of %d tests failed." % (failed, len(results)))
        return 1
    print("All %d tests passed." % len(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
