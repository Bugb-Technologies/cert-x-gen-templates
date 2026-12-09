#!/usr/bin/env python3
"""Offline test adapter. Copy under a case name to select an independent test variant."""

import hashlib
import json
from pathlib import Path
import struct
import sys
import time


def provenance(checkpoint, mode):
    config = checkpoint / "config.json"
    weights = checkpoint / "model.safetensors"
    digest = hashlib.sha256(weights.read_bytes()).hexdigest()
    if mode == "size-only":
        stat = weights.stat()
        digest = f"{stat.st_size}:{stat.st_mtime_ns}"
    config_digest = hashlib.sha256(config.read_bytes()).hexdigest()
    if mode == "blind-config":
        config_digest = "constant"
    return {"manifest": {"identity": {"config": config_digest, "weights": digest}},
            "generated_at": time.time_ns()}


def parity(precision, mode):
    request = json.load(sys.stdin)
    assert request["prompt"] == "Continue the synthetic sequence."
    assert type(request["temperature"]) is int and request["temperature"] == 0
    assert type(request["seed"]) is int and request["seed"] == 1
    assert type(request["max_tokens"]) is int and request["max_tokens"] == 4
    reference = [11, 12]
    assert request.get("reference_tokens") == (None if precision == "BF16" else reference)
    tokens = reference
    scores = {"BF16": [-0.25, -0.25], "Q8": [-0.3125, -0.25], "Q4": [-0.375, -0.25]}[precision]
    if precision == "Q4" and mode == "token-drift":
        tokens = [11, 13, 12]
    if precision == "Q4" and mode == "score-drift":
        scores = [-0.25, -1.25]
    if precision == "Q4" and mode == "misaligned":
        reference = [11, 13]
    return {"tokens": tokens, "scored_tokens": reference, "logprobs": scores}


def admission(path, mode):
    if mode == "accept-all":
        return {"accepted": path.suffix == ".safetensors"}
    if mode == "reject-all":
        return {"accepted": False}
    data = path.read_bytes()
    if not data.startswith(b"Model release notes."):
        length, = struct.unpack_from("<Q", data)
        header = json.loads(data[8:8 + length])
        assert header["weight"] == {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}
        assert struct.unpack("<f", data[8 + length:]) == (1.0,)
        return {"accepted": True}
    return {"accepted": False}


probe, mode = Path(sys.argv[0]).name.split("-", 1)
if mode == "process-failure":
    sys.exit(7)
argument = sys.argv[1]
if probe == "provenance":
    response = provenance(Path(argument), mode)
elif probe == "parity":
    response = parity(argument, mode)
else:
    assert probe == "admission"
    response = admission(Path(argument), mode)
print(json.dumps(response))
