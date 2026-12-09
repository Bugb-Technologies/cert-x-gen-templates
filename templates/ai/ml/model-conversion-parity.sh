#!/usr/bin/env bash
# @id: model-conversion-parity
# @name: Model conversion parity across precisions
# @author: BugB Technologies
# @severity: low
# @description: Measures greedy token edit distance and log-probability drift for Q8 and Q4 against a repeated BF16 control for the same prompt.
# @tags: cli, model, quantization, conversion, parity
# @target_kinds: cli
# @oracles: differential

# shellcheck source=model-file-probes.lib
source "$(dirname "$0")/model-file-probes.lib" || {
    printf '%s\n' '{"findings":[],"metadata":{"status":"errored","detail":"model probe library unavailable"}}'
    exit 0
}
model_file_probe model_parity
