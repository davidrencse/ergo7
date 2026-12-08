"""Run local Reid gates and save independently generated command logs and input hashes.

This is an initial local harness, not a signed CI attestation or a sandbox.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def source_inventory():
    paths = [ROOT / name for name in ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "AGENTS.md", "README.md", ".gitignore", ".gitattributes", ".npmrc", "package.json", "package-lock.json"]]
    for directory in ["crates", "scripts", "tools", "docs", ".github", "verification"]:
        paths.extend(p for p in (ROOT / directory).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    paths.extend(p for p in (ROOT / "desktop").rglob("*") if p.is_file() and "resources" not in p.relative_to(ROOT / "desktop").parts and "fonts" not in p.relative_to(ROOT / "desktop").parts)
    return {str(p.relative_to(ROOT)).replace("\\", "/"): digest(p.read_bytes()) for p in sorted(paths) if p.is_file()}


def architecture(metadata):
    allowed = {
        "reid-model": set(), "reid-memory": {"reid-model"},
        "reid-translate": {"reid-model"}, "reid-symbols": {"reid-model"},
        "reid-core": {"reid-model", "reid-memory", "reid-translate"},
        "reid-os": {"reid-model", "reid-core", "reid-memory", "reid-symbols"},
        "reid-case": {"reid-model"},
        "reid-detect": {"reid-model"},
        # Temporary direct call in explicitly unisolated M1 mode; worker is not yet built.
        "reid-cli": {"reid-model", "reid-core", "reid-os", "reid-case", "reid-detect"},
    }
    failures = []
    for package in metadata["packages"]:
        if package["name"] not in allowed:
            failures.append("Unreviewed workspace package: " + package["name"])
            continue
        for dependency in package["dependencies"]:
            if dependency["kind"] == "dev":
                continue
            if dependency["name"].startswith("reid-") and dependency["name"] not in allowed[package["name"]]:
                failures.append(f"Forbidden dependency: {package['name']} -> {dependency['name']}")
    return failures


def verify(output_root):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = output_root / stamp
    output.mkdir(parents=True, exist_ok=False)
    before = source_inventory()
    report = {"schema": "reid.local-verification/1", "started_utc": stamp, "host": platform.platform(), "source_files": before, "commands": []}
    commands = [
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked", "--offline"],
        ["cargo", "fmt", "--all", "--", "--check"],
        ["cargo", "check", "--workspace", "--all-targets", "--locked", "--offline"],
        ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--offline", "--", "-D", "warnings"],
        ["cargo", "test", "--workspace", "--locked", "--offline"],
        ["node", "--check", "desktop/main.cjs"],
        ["node", "--check", "desktop/preload.cjs"],
        ["node", "--check", "desktop/service.cjs"],
        ["node", "--check", "desktop/renderer/app.js"],
        ["node", "desktop/build.mjs", "--prepare"],
        ["node", "--test", "desktop/tests/service.test.cjs"],
        ["node", "node_modules/@playwright/test/cli.js", "test", "--config", "desktop/playwright.config.cjs"],
    ]
    passed = True
    for index, command in enumerate(commands):
        start = time.monotonic()
        try:
            result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=600, check=False)
            stdout, stderr, code = result.stdout, result.stderr, result.returncode
        except (OSError, subprocess.TimeoutExpired) as error:
            stdout, stderr, code = b"", str(error).encode("utf-8"), -1
        (output / f"{index}.stdout.log").write_bytes(stdout)
        (output / f"{index}.stderr.log").write_bytes(stderr)
        entry = {"argv": command, "exit_code": code, "seconds": time.monotonic() - start, "stdout_sha256": digest(stdout), "stderr_sha256": digest(stderr)}
        if index == 0 and code == 0:
            try:
                failures = architecture(json.loads(stdout))
            except (KeyError, ValueError, TypeError) as error:
                failures = [str(error)]
            entry["architecture_failures"] = failures
            if failures:
                code = 1
        report["commands"].append(entry)
        passed &= code == 0
        print(("PASS " if code == 0 else "FAIL ") + " ".join(command), flush=True)
    report["source_unchanged"] = source_inventory() == before
    passed &= report["source_unchanged"]
    report["passed"] = passed
    (output / "evidence.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Evidence: {output}", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=ROOT / "artifacts" / "verification")
    sys.exit(verify(parser.parse_args().output_root))
