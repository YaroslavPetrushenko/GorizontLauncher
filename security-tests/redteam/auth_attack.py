#!/usr/bin/env python3
"""Authorized red-team harness for the LOCAL GorizontAuthPlugin instance.

Safety rails:
  * only loopback TCP destinations (127.0.0.0/8 or ::1) are accepted;
  * only loopback source addresses are accepted for the IP-rotation scenario;
  * TLS is verified against the pinned Gorizont Auth Root CA and the hostname mc.gorizont.fun.

The script deliberately uses the same request format as a malicious launcher copy:
it has the shared HMAC secret and can speak the plugin's HTTPS protocol. It does NOT
have the server's private TLS key, so it still cannot impersonate the server.

Scenarios (can be combined, default = register-race,register-takeover,login-race):
  register-race     24 concurrent sign-ups of one new nickname with different passwords.
  register-takeover 24 concurrent attempts to re-register an existing nickname.
  login-race        24 concurrent wrong passwords for one existing account, then the real
                    password from the locked address; also verifies login from a clean address.
  ip-rotation       EXPERIMENTAL EXPECTED FINDING: wrong guesses from different loopback
                    source addresses simulate a VPN/botnet rotating IPv4 and show that an
                    IP-only limit can be bypassed. No device/account limiter exists yet.

Examples:
  set GORIZONT_REDTEAM_HMAC=local-redteam-only-hmac-secret-not-for-production
  python security-tests/redteam/auth_attack.py
  python security-tests/redteam/auth_attack.py --scenario ip-rotation
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hmac
import http.client
import ipaddress
import json
import secrets
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SERVER_NAME = "mc.gorizont.fun"
DEFAULT_CA = Path(__file__).resolve().parents[2] / "src-tauri" / "certs" / "gorizont-auth.pem"
DEFAULT_HMAC = "local-redteam-only-hmac-secret-not-for-production"
DEFAULT_SCENARIOS = ["register-race", "register-takeover", "login-race"]
ALL_SCENARIOS = DEFAULT_SCENARIOS + ["ip-rotation"]
# Eight simultaneous HTTPS clients are enough to exceed a five-attempt limit while Java HttpsServer
# remains responsive on a small local test machine (a 24-way TLS handshake stampede can time out).
ATTACK_THREADS = 8


@dataclass
class Reply:
    status: int
    json: dict[str, Any]


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to the loopback test server while verifying TLS for mc.gorizont.fun."""

    def __init__(self, real_host: str, port: int, context: ssl.SSLContext, source_ip: str, timeout: float = 45.0):
        super().__init__(SERVER_NAME, port, timeout=timeout, context=context)
        self._real_host = real_host
        self._source_ip = source_ip

    def connect(self) -> None:
        sock = socket.create_connection((self._real_host, self.port), self.timeout, source_address=(self._source_ip, 0))
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=SERVER_NAME)
        except Exception:
            sock.close()
            raise


class LocalAuthAPI:
    def __init__(self, host: str, port: int, ca_file: Path, hmac_secret: str):
        try:
            addr = ipaddress.ip_address(host)
        except ValueError as exc:
            raise SystemExit(f"Refusing non-IP host {host!r}: this harness is only for the local test server") from exc
        if not addr.is_loopback:
            raise SystemExit(f"Refusing non-loopback destination {host}: only 127.0.0.0/8 and ::1 are allowed")
        if not ca_file.is_file():
            raise SystemExit(f"Pinned CA file not found: {ca_file}")
        if not hmac_secret:
            raise SystemExit("Set GORIZONT_REDTEAM_HMAC or --hmac-secret to the LOCAL test server secret")
        self.host = host
        self.port = port
        self.hmac_secret = hmac_secret.encode("utf-8")
        self.ssl = ssl.create_default_context(cafile=str(ca_file))
        self.ssl.check_hostname = True
        self.ssl.verify_mode = ssl.CERT_REQUIRED
        self.ssl.minimum_version = ssl.TLSVersion.TLSv1_2

    @staticmethod
    def _loopback_source(ip: str) -> str:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise SystemExit(f"Bad loopback source address: {ip}") from exc
        if not addr.is_loopback:
            raise SystemExit(f"Refusing non-loopback source address: {ip}")
        return str(addr)

    def send(self, connection: PinnedHTTPSConnection, path: str, payload: dict[str, Any]) -> Reply:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        timestamp = int(time.time())
        nonce = secrets.token_hex(16)
        signature = hmac.new(self.hmac_secret, f"{timestamp}\n{nonce}\n{body}".encode("utf-8"), "sha256").hexdigest()
        headers = {
            "Content-Type": "application/json",
            "X-Gorizont-Signature": f"t={timestamp},n={nonce},v1={signature}",
            "Connection": "close",
        }
        connection.request("POST", path, body=body.encode("utf-8"), headers=headers)
        response = connection.getresponse()
        raw = response.read().decode("utf-8", "replace")
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"status": "non-json", "raw": raw[:200]}
        return Reply(response.status, parsed)

    def request(self, path: str, payload: dict[str, Any], source_ip: str) -> Reply:
        connection = PinnedHTTPSConnection(self.host, self.port, self.ssl, self._loopback_source(source_ip))
        try:
            connection.connect()
            return self.send(connection, path, payload)
        finally:
            connection.close()

    def health(self) -> bool:
        connection = PinnedHTTPSConnection(self.host, self.port, self.ssl, "127.0.0.1", timeout=8)
        try:
            connection.request("GET", "/health")
            response = connection.getresponse()
            body = response.read()
            return response.status == 200 and b'"ok"' in body
        finally:
            connection.close()


def parallel_requests(api: LocalAuthAPI, count: int, source: str, path: str, payload) -> list[Reply]:
    barrier = threading.Barrier(count)

    def worker(index: int) -> Reply:
        barrier.wait(timeout=30)
        return api.request(path, payload(index), source)

    with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
        futures = [pool.submit(worker, i) for i in range(count)]
        return [future.result(timeout=60) for future in futures]


def status_counts(replies: list[Reply]) -> collections.Counter:
    return collections.Counter(reply.json.get("status", f"http-{reply.status}") for reply in replies)


def report_counts(title: str, counts: collections.Counter) -> None:
    print(f"  {title}: " + ", ".join(f"{name}={value}" for name, value in sorted(counts.items())))


def random_nick(prefix: str) -> str:
    # 3..16 chars, letters/digits/underscore only.
    return prefix + secrets.token_hex(4)


def register_account(api: LocalAuthAPI, source: str, nickname: str, password: str) -> None:
    reply = api.request("/auth/register", {"nickname": nickname, "password": password, "device_fp": "redteam-local"}, source)
    if reply.json.get("status") != "registered":
        raise RuntimeError(f"setup registration failed: {reply.status} {reply.json}")
    reply.json.pop("token", None)


def scenario_register_race(api: LocalAuthAPI, attack_source: str) -> bool:
    print(f"[1] register-race: {ATTACK_THREADS} simultaneous registrations of one new nickname")
    nickname = random_nick("Rt")
    passwords = [f"Race-{nickname}-{i}-LongPassword!" for i in range(ATTACK_THREADS)]
    replies = parallel_requests(api, ATTACK_THREADS, attack_source, "/auth/register", lambda i: {"nickname": nickname, "password": passwords[i], "device_fp": "redteam-local"})
    counts = status_counts(replies)
    report_counts("responses", counts)
    ok = counts["registered"] == 1 and counts["already_exists"] <= 4 and counts["locked"] + counts["already_exists"] + counts["registered"] == ATTACK_THREADS
    print(f"  VERDICT: {'DEFENDED' if ok else 'VULNERABLE'} — only one account/password may win; the rest must be throttled or locked")
    return ok


def scenario_register_takeover(api: LocalAuthAPI, setup_source: str, attack_source: str, verify_source: str) -> bool:
    print(f"[2] register-takeover: {ATTACK_THREADS} simultaneous attempts to re-register an existing nickname")
    nickname = random_nick("Take")
    original = "Original-Good-Passphrase-2026!"
    register_account(api, setup_source, nickname, original)
    hijack_passwords = [f"Hijack-{nickname}-{i}-LongPassword!" for i in range(ATTACK_THREADS)]
    replies = parallel_requests(api, ATTACK_THREADS, attack_source, "/auth/register", lambda i: {"nickname": nickname, "password": hijack_passwords[i], "device_fp": "redteam-local"})
    counts = status_counts(replies)
    report_counts("responses", counts)
    attack_ok = counts["registered"] == 0 and counts["already_exists"] <= 4
    # The legitimate owner from a clean address must still be able to log in with the original password.
    legit = api.request("/auth/login", {"nickname": nickname, "password": original, "device_fp": "redteam-local"}, verify_source)
    legit_ok = legit.json.get("status") == "ok"
    legit.json.pop("token", None)
    print(f"  legitimate login from clean address: {legit.json.get('status')}")
    ok = attack_ok and legit_ok
    print(f"  VERDICT: {'DEFENDED' if ok else 'VULNERABLE'} — original password was not overwritten")
    return ok


def scenario_login_race(api: LocalAuthAPI, setup_source: str, attack_source: str, verify_source: str) -> bool:
    print(f"[3] login-race: {ATTACK_THREADS} simultaneous wrong passwords, then the real one from the locked address")
    nickname = random_nick("Login")
    original = "Correct-Horse-Battery-Staple-42!"
    register_account(api, setup_source, nickname, original)
    guesses = [f"Wrong-Guess-{nickname}-{i}!" for i in range(ATTACK_THREADS)]
    replies = parallel_requests(api, ATTACK_THREADS, attack_source, "/auth/login", lambda i: {"nickname": nickname, "password": guesses[i], "device_fp": "redteam-local"})
    counts = status_counts(replies)
    report_counts("responses", counts)
    # Four wrong answers are reported as invalid_password; the fifth reserves+fails and returns locked.
    # A vulnerable old build checked all simultaneous requests and returned invalid_password for each.
    no_success = counts["ok"] == 0
    bounded = counts["invalid_password"] <= 4
    honest_locked = counts["locked"] >= ATTACK_THREADS - 4
    after_lock = api.request("/auth/login", {"nickname": nickname, "password": original, "device_fp": "redteam-local"}, attack_source)
    after_lock.json.pop("token", None)
    blocked = after_lock.json.get("status") == "locked"
    print(f"  real password from locked address: {after_lock.json.get('status')}")
    legit = api.request("/auth/login", {"nickname": nickname, "password": original, "device_fp": "redteam-local"}, verify_source)
    legit_ok = legit.json.get("status") == "ok"
    legit.json.pop("token", None)
    print(f"  real password from clean address: {legit.json.get('status')}")
    ok = no_success and bounded and honest_locked and blocked and legit_ok
    print(f"  VERDICT: {'DEFENDED' if ok else 'VULNERABLE'} — at most five BCrypt checks, lockout enforced even for the correct password")
    return ok


def scenario_ip_rotation(api: LocalAuthAPI, setup_source: str) -> bool:
    print("[4] ip-rotation: known expected limitation — guesses from different loopback IPv4 sources")
    nickname = random_nick("Vpn")
    original = "Rotation-Guess-Number-Six-2026!"
    register_account(api, setup_source, nickname, original)
    candidates = ["guess-one", "guess-two", "guess-three", "guess-four", "guess-five", original]
    results: list[tuple[int, str, dict]] = []
    for index, candidate in enumerate(candidates):
        source = f"127.0.1.{index + 1}"
        reply = api.request("/auth/login", {"nickname": nickname, "password": candidate, "device_fp": "redteam-local"}, source)
        reply.json.pop("token", None)
        results.append((index + 1, source, reply.json.get("status", "?")))
        print(f"  source {source}: {reply.json.get('status')}")
    breached = any(status == "ok" for _, _, status in results)
    print("  FINDING: " + ("BYPASSED — a fresh IP gets a fresh five-attempt bucket; correct password succeeded after rotation" if breached else "not bypassed in this run"))
    print("  This is the residual risk of an IP-only limiter. A per-account/device limiter or 2FA is required to stop VPN/botnet rotation.")
    return breached


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="127.0.0.1", help="loopback destination IP (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=22754)
    parser.add_argument("--ca", default=str(DEFAULT_CA), help="pinned root CA PEM")
    parser.add_argument("--hmac-secret", default=None, help="or env GORIZONT_REDTEAM_HMAC")
    parser.add_argument("--scenario", action="append", choices=ALL_SCENARIOS + ["all"], help="may be repeated; default basic scenarios; 'all' includes ip-rotation")
    args = parser.parse_args()
    hmac_secret = args.hmac_secret or __import__("os").environ.get("GORIZONT_REDTEAM_HMAC") or DEFAULT_HMAC
    api = LocalAuthAPI(args.host, args.port, Path(args.ca), hmac_secret)
    try:
        if not api.health():
            print("Local auth API did not answer /health", file=sys.stderr)
            return 1
    except (OSError, ssl.SSLError) as exc:
        print(f"Cannot reach pinned local HTTPS API: {exc}", file=sys.stderr)
        return 1
    print(f"Authorized local target: https://{SERVER_NAME}:{args.port} -> loopback {args.host} (certificate pin verified)")
    selected = args.scenario or DEFAULT_SCENARIOS
    if "all" in selected:
        selected = ALL_SCENARIOS
    # Distinct loopback source addresses keep each scenario's lockout independent (127.0.0.1 is kept for health only).
    results: dict[str, bool] = {}
    if "register-race" in selected:
        results["register-race"] = scenario_register_race(api, "127.0.0.11")
    if "register-takeover" in selected:
        results["register-takeover"] = scenario_register_takeover(api, "127.0.0.12", "127.0.0.13", "127.0.0.14")
    if "login-race" in selected:
        results["login-race"] = scenario_login_race(api, "127.0.0.15", "127.0.0.16", "127.0.0.17")
    if "ip-rotation" in selected:
        results["ip-rotation-bypassed"] = scenario_ip_rotation(api, "127.0.0.20")
    protected = [value for key, value in results.items() if key != "ip-rotation-bypassed"]
    print("\nSUMMARY: " + ", ".join(f"{key}={'PASS' if value else 'FAIL'}" for key, value in results.items()))
    return 0 if all(protected) else 2


if __name__ == "__main__":
    raise SystemExit(main())
