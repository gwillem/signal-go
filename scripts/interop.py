"""Opt-in live interoperability test. Use only a dedicated two-account Go store."""

import argparse
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.request
import uuid


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def endpoint():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()


def java_envelope(number, marker):
    result = subprocess.run(
        ["signal-cli-java", "-a", number, "-o", "json", "receive", "-t", "3"],
        capture_output=True, timeout=45,
    )
    require(result.returncode == 0, "Java receive failed")
    for line in result.stdout.splitlines():
        if marker.encode() in line:
            return json.loads(line)["envelope"]
    raise RuntimeError("Missing Java event")


def check_socket(family, address):
    with socket.socket(family) as sock:
        sock.settimeout(4)
        sock.connect(address)
        sock.sendall(b'{"jsonrpc":"2.0","method":"version","id":9}\n')
        with sock.makefile() as stream:
            reply = json.loads(stream.readline())
            require(reply["id"] == 9 and reply["result"]["version"], "Bad socket reply")


@contextlib.contextmanager
def daemon(command, opener):
    with tempfile.TemporaryDirectory() as work:
        tcp, http = endpoint(), endpoint()
        while tcp == http:
            http = endpoint()
        path = str(Path(work) / "interop.sock")
        base = f"http://127.0.0.1:{http[1]}/api/v1/"
        process = subprocess.Popen(
            command + ["daemon", "--tcp", f"127.0.0.1:{tcp[1]}",
                       "--http", f"127.0.0.1:{http[1]}", "--socket", path,
                       "--no-receive-stdout"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            for _ in range(100):
                require(process.poll() is None, "Go daemon exited")
                try:
                    with opener.open(base + "check", timeout=2) as response:
                        if response.status == 200 and Path(path).exists():
                            break
                except OSError:
                    pass
                time.sleep(0.1)
            else:
                raise RuntimeError("Daemon startup timed out")
            check_socket(socket.AF_UNIX, path)
            check_socket(socket.AF_INET, tcp)
            print("Unix, TCP and HTTP health passed")
            yield base
        finally:
            process.terminate()
            try:
                process.wait(timeout=12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def exchange(opener, base, sender, target, marker):
    with opener.open(base + "events", timeout=35) as events:
        params = dict(account=sender, recipient=target["aci"], message=marker,
                      textStyle=["0:6:BOLD"])
        body = json.dumps(dict(jsonrpc="2.0", method="send", params=params, id=1))
        request = urllib.request.Request(base + "rpc", body.encode(),
                                         {"Content-Type": "application/json"})
        with opener.open(request, timeout=40) as response:
            result = json.load(response)["result"]
        require(result["results"][0]["type"] == "SUCCESS", "HTTP send failed")
        deadline = time.monotonic() + 40
        for line in events:
            if time.monotonic() >= deadline:
                break
            if line.startswith(b"data:") and marker.encode() in line:
                event = json.loads(line[5:])
                if event["account"] == target["number"]:
                    return result["timestamp"], event["envelope"]
    raise RuntimeError("No matching SSE delivery")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", required=True, type=Path)
    parser.add_argument("--send", action="store_true", required=True,
                        help="Send one real message and consume pending test messages")
    args = parser.parse_args()
    sender = os.environ["SIGNAL_TEST_FROM"]
    receiver = os.environ["SIGNAL_TEST_TO"]
    require(sender != receiver and sender.startswith("+") and receiver.startswith("+"),
            "Supply two distinct test numbers")
    command = ["./signal-cli", "-d", str(args.store), "-o", "json"]
    accounts = json.loads(subprocess.check_output(command + ["listAccounts"],
                                                 stderr=subprocess.DEVNULL))
    require(len(accounts) == 2 and {a["number"] for a in accounts} == {sender, receiver},
            "Store must contain exactly the two supplied test accounts")
    target = next(a for a in accounts if a["number"] == receiver)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    marker = "signal-go interoperability " + uuid.uuid4().hex[:12]
    with daemon(command, opener) as base:
        timestamp, go = exchange(opener, base, sender, target, marker)
    transcript = java_envelope(sender, marker)["syncMessage"]["sentMessage"]
    java = java_envelope(receiver, marker)
    require(set(go) == set(java), "Envelope field names differ")
    require(go["sourceUuid"] == java["sourceUuid"], "Sender differs")
    for event in (go, java):
        require(event["timestamp"] == timestamp, "Timestamp differs")
        require(event["serverDeliveredTimestamp"] > 0, "Missing server delivery time")
    require(transcript["message"] == marker and transcript["timestamp"] == timestamp,
            "Transcript differs")
    diff = {k for k in set(go["dataMessage"]) | set(java["dataMessage"])
            if go["dataMessage"].get(k) != java["dataMessage"].get(k)}
    require(not diff, "Data message values differ for " + ", ".join(sorted(diff)))
    require(go["dataMessage"]["textStyles"][0]["style"] == "BOLD", "Lost style")
    print("HTTP send, SSE delivery, Java transcript and Java data message comparison passed")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # subprocess errors and URLs may contain private account information.
        raise SystemExit(str(error) if isinstance(error, RuntimeError) else type(error).__name__)
