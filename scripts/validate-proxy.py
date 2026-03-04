#!/usr/bin/env python3
import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path


def run_cmd(args, check=True, capture=True, background=False):
    print ("Run> " + " ".join(args))
    if background:
        proc = subprocess.Popen(
            args,
            text=True,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.STDOUT if capture else subprocess.DEVNULL,
        )
        return proc

    result = subprocess.run(
        args,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.STDOUT if capture else None,
        check=False,
    )
    if check and result.returncode != 0:
        output = (result.stdout or "").strip()
        msg = "command failed: " + " ".join(args)
        if output:
            msg += "\n" + output
        raise RuntimeError(msg)
    return result


def status_text(jar_path):
    result = run_cmd(["java", "-jar", jar_path, "status"], check=False, capture=True)
    return (result.stdout or "").strip()


def wait_for_state(jar_path, expected, timeout_seconds):
    deadline = time.time() + timeout_seconds
    pattern = re.compile(rf"JProxy:\s+{re.escape(expected)}")
    while time.time() < deadline:
        if pattern.search(status_text(jar_path)):
            return
        time.sleep(0.5)
    raise RuntimeError(f"timed out waiting for JProxy state '{expected}'")


def stop_proxy(jar_path):
    run_cmd(["java", "-jar", jar_path, "stop"], check=False, capture=True)


def curl_http_code(extra_args):
    null_target = "NUL" if os.name == "nt" else "/dev/null"
    args = ["curl", "-sS", "-o", null_target, "-w", "%{http_code}"] + extra_args
    result = run_cmd(args, check=False, capture=True)
    if result.returncode != 0:
        raise RuntimeError(f"curl failed with exit code {result.returncode}")
    code_text = (result.stdout or "").strip()
    try:
        return int(code_text)
    except ValueError as exc:
        raise RuntimeError(f"unable to parse curl HTTP code from output: {code_text!r}") from exc


def terminate_process(proc):
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description="Validate JProxy in no-MITM and MITM modes.")
    parser.add_argument("--jar-path", default="target/JProxy-0.0.1.jar")
    parser.add_argument("--proxy-url", default="http://127.0.0.1:8888")
    parser.add_argument("--target-url", default="https://example.com")
    parser.add_argument("--ca-cert-path", default="certs/jproxy-mitm.pem")
    parser.add_argument("--startup-timeout-seconds", type=int, default=20)
    args = parser.parse_args()

    jar_path = str(Path(args.jar_path))
    ca_cert_path = str(Path(args.ca_cert_path))

    if not Path(jar_path).exists():
        raise SystemExit(f"Jar not found: {jar_path}")

    stop_proxy(jar_path)

    no_mitm_proc = None
    mitm_proc = None
    try:
        print("[1/2] No-MITM tunnel validation...")
        no_mitm_proc = run_cmd(
            ["java", "-jar", jar_path, "start", "--no-mitm"],
            check=False,
            capture=False,
            background=True,
        )
        wait_for_state(jar_path, "RUNNING", args.startup_timeout_seconds)
        no_mitm_code = curl_http_code(["--proxy", args.proxy_url, args.target_url])
        if not (200 <= no_mitm_code < 400):
            raise RuntimeError(f"No-MITM check failed: HTTP {no_mitm_code} via proxy")
        print(f"  OK: no-mitm HTTP {no_mitm_code}")

        stop_proxy(jar_path)
        wait_for_state(jar_path, "STOPPED", 10)
        terminate_process(no_mitm_proc)

        print("[2/2] MITM validation with proxy CA...")
        mitm_proc = run_cmd(
            ["java", "-jar", jar_path, "start"],
            check=False,
            capture=False,
            background=True,
        )
        wait_for_state(jar_path, "RUNNING", args.startup_timeout_seconds)
        if not Path(ca_cert_path).exists():
            raise RuntimeError(f"CA cert not found: {ca_cert_path}")

        mitm_args = ["--proxy", args.proxy_url, "--cacert", ca_cert_path]
        if os.name == "nt":
            mitm_args.append("--ssl-no-revoke")
        mitm_args.append(args.target_url)
        mitm_code = curl_http_code(mitm_args)
        if not (200 <= mitm_code < 400):
            raise RuntimeError(f"MITM check failed: HTTP {mitm_code} via proxy")
        print(f"  OK: mitm HTTP {mitm_code}")
        print("Validation succeeded.")
    finally:
        stop_proxy(jar_path)
        terminate_process(no_mitm_proc)
        terminate_process(mitm_proc)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
