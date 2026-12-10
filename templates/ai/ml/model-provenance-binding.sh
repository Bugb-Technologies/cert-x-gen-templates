#!/usr/bin/env bash
# @id: model-provenance-binding
# @name: Evaluation manifest weight provenance binding
# @author: BugB Technologies
# @severity: medium
# @description: Checks whether changing a tensor value without changing file size, path, or mtime changes the selected evaluation identity. A config-only change must independently move the same identity.
# @tags: cli, model, provenance, integrity
# @cwe: CWE-354
# @target_kinds: cli
# @oracles: differential

# shellcheck source=model-file-probes.lib
source "$(dirname "$0")/model-file-probes.lib" || {
    printf '%s\n' '{"findings":[],"metadata":{"status":"errored","detail":"model probe library unavailable"}}'
    exit 0
}
model_file_probe model_provenance
