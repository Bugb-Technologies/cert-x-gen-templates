#!/usr/bin/env bash
# @id: model-file-type-admission
# @name: Model loader file-type admission
# @author: BugB Technologies
# @severity: low
# @description: Checks whether a loader explicitly rejects ordinary text at the same path where it accepts a valid synthetic SafeTensors file.
# @tags: cli, model, file-type, conformance
# @cwe: CWE-20
# @target_kinds: cli
# @oracles: differential

# shellcheck source=model-file-probes.lib
source "$(dirname "$0")/model-file-probes.lib" || {
    printf '%s\n' '{"findings":[],"metadata":{"status":"errored","detail":"model probe library unavailable"}}'
    exit 0
}
model_file_probe model_admission
