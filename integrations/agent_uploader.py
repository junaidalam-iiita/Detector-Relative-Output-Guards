#!/usr/bin/env python3
"""Run the native collector and forward each normalized JSON event securely.

Two signing modes:
  * shared secret (HMAC-SHA256), the default, with --signing-key;
  * hardware key (ECDSA P-256), with --tpm-signer pointing at agentsec_tpm_signer.exe
    and --key-name. The private key never leaves the TPM. Each upload carries a
    sequence number and the previous chain link; the state is kept in --chain-state.
    --software-key PEM exists for tests on machines without a TPM.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request


GENESIS = "0" * 64


class ChainSigner:
    """ECDSA signer plus the agent side of the telemetry hash chain."""

    def __init__(self, state_path: str, tpm_signer: str | None = None, key_name: str | None = None,
                 software_key: str | None = None):
        self.state_path, self.tpm_signer, self.key_name = state_path, tpm_signer, key_name
        self.private = None
        if software_key:
            from cryptography.hazmat.primitives import serialization
            with open(software_key, "rb") as handle:
                self.private = serialization.load_pem_private_key(handle.read(), password=None)
        try:
            with open(state_path, encoding="utf-8") as handle:
                state = json.load(handle)
            self.seq, self.head = int(state["seq"]), str(state["head"])
        except FileNotFoundError:
            self.seq, self.head = 0, GENESIS

    def sign(self, message: bytes) -> str:
        if self.private is not None:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            return self.private.sign(message, ec.ECDSA(hashes.SHA256())).hex()
        result = subprocess.run([self.tpm_signer, "sign", self.key_name], input=message, capture_output=True,
                                check=True, timeout=10)
        return result.stdout.decode().strip()

    def headers(self, timestamp: str, nonce: str, body: bytes) -> tuple[dict[str, str], str]:
        seq, prev = self.seq + 1, self.head
        digest = hashlib.sha256(body).hexdigest()
        message = f"{timestamp}\n{nonce}\n{seq}\n{prev}\n{digest}".encode()
        link = hashlib.sha256(f"agentsec-chain-v1\n{seq}\n{prev}\n{digest}".encode()).hexdigest()
        return {"X-Agent-Seq": str(seq), "X-Agent-Prev": prev, "X-Agent-Signature": self.sign(message)}, link

    def commit(self, link: str) -> None:
        self.seq, self.head = self.seq + 1, link
        temporary = self.state_path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump({"seq": self.seq, "head": self.head}, handle)
        import os
        os.replace(temporary, self.state_path)


def send(url: str, agent_id: str, signing_key: str | None, body: bytes, chain: ChainSigner | None = None) -> None:
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    headers = {"Content-Type": "application/json", "X-Agent-Id": agent_id,
               "X-Agent-Timestamp": timestamp, "X-Agent-Nonce": nonce}
    link = None
    if chain is not None:
        extra, link = chain.headers(timestamp, nonce, body)
        headers.update(extra)
    else:
        message = f"{timestamp}\n{nonce}\n{hashlib.sha256(body).hexdigest()}".encode()
        headers["X-Agent-Signature"] = hmac.new(bytes.fromhex(signing_key or ""), message, hashlib.sha256).hexdigest()
    request = urllib.request.Request(url.rstrip("/") + "/api/v1/events", data=body, method="POST", headers=headers)
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status != 202:
            raise RuntimeError(f"backend returned {response.status}")
    if chain is not None and link is not None:
        chain.commit(link)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", required=True)
    parser.add_argument("--backend", required=True)
    parser.add_argument("--agent-id", required=True)
    parser.add_argument("--signing-key", help="one-time signing key returned at enrollment (HMAC mode)")
    parser.add_argument("--tpm-signer", help="path to agentsec_tpm_signer.exe (hardware-key mode)")
    parser.add_argument("--key-name", default="agentsec-agent", help="TPM key name")
    parser.add_argument("--software-key", help="PEM private key, for tests without a TPM")
    parser.add_argument("--chain-state", default="agentsec-chain.json")
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    chain = None
    if args.tpm_signer or args.software_key:
        chain = ChainSigner(args.chain_state, args.tpm_signer, args.key_name, args.software_key)
    elif not args.signing_key:
        parser.error("give --signing-key, --tpm-signer or --software-key")
    command = [args.collector] + (["--once"] if args.once else [])
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=sys.stderr, text=True, encoding="utf-8")
    assert process.stdout is not None
    for line in process.stdout:
        try:
            payload = json.loads(line)
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode()
            send(args.backend, args.agent_id, args.signing_key, body, chain)
        except (ValueError, urllib.error.URLError, RuntimeError, subprocess.SubprocessError) as error:
            print(f"uploader: event rejected: {error}", file=sys.stderr)
    return process.wait()


if __name__ == "__main__":
    raise SystemExit(main())

