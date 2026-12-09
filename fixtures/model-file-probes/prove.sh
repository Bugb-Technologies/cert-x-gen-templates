#!/usr/bin/env bash
# Exercise template-declared verdicts through cxg's real scan and JSON ledger.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd -P)"
REPO="$(cd "$HERE/../.." && pwd -P)"
CXG="${CXG:-$(command -v cxg)}"
LAB="$(mktemp -d)"
trap 'rm -rf "$LAB"' EXIT
mkdir "$LAB/home"

provenance='{"model_provenance":{"identity_path":["manifest","identity"]}}'
parity='{"model_parity":{"prompt":"Continue the synthetic sequence.","max_tokens":4,"max_token_edits":0,"max_logprob_delta":0.125}}'
admission='{"model_admission":{"format":"safetensors"}}'

prove() {
    local template="$1" case_name="$2" context="$3" expected="$4" detail="$5"
    local target="$LAB/$case_name" report="$LAB/report-$case_name-$expected"
    cp "$HERE/adapter.py" "$target"
    chmod +x "$target"
    if ! HOME="$LAB/home" CERT_X_GEN_HOME="$LAB/home" CXG_NO_BANNER=1 \
        "$CXG" scan --disable-update-check --no-author --no-color --scope "cli://$target" \
        --templates "$REPO/templates/ai/ml/$template.sh" --context "$context" \
        --output "$report" --output-format json >"$report.log" 2>&1; then
        cat "$report.log" >&2
        return 1
    fi
    python3 -I - "$report.json" "$template" "$case_name" "$expected" "$detail" <<'PY'
import json
from pathlib import Path
import sys

path, template, case_name, status, detail = sys.argv[1:]
report = json.loads(Path(path).read_text())
execution, = report["executions"]
assert execution["template_id"] == template, execution
assert execution["status"] == status, execution
assert execution["target_kind"] == "cli" and execution["declared_by_template"], execution
assert execution["exit_code"] == 0 and detail in execution["detail"], execution
assert execution["findings"] == len(report["findings"]) == int(status == "confirmed"), report
if status == "confirmed":
    evidence = report["findings"][0]["evidence"]["data"]
    if case_name == "provenance-size-only":
        assert evidence["original_sha256"] != evidence["changed_sha256"], evidence
        assert evidence["config_control_changed"] and evidence["repeated_baseline_stable"], evidence
    elif case_name == "parity-token-drift":
        assert evidence["comparisons"]["Q4"] == {"token_edits": 1, "max_logprob_delta": 0.125}, evidence
    elif case_name == "parity-score-drift":
        assert evidence["comparisons"]["Q4"] == {"token_edits": 0, "max_logprob_delta": 1.0}, evidence
    else:
        assert evidence["valid_control_accepted_twice"] and evidence["ordinary_text_accepted"], evidence
print(f"{case_name} -> {status}")
PY
}

prove model-provenance-binding provenance-size-only "$provenance" confirmed 'ignores a same-size weight change'
prove model-provenance-binding provenance-digest "$provenance" refuted 'both controls passed'
prove model-provenance-binding provenance-blind-config "$provenance" errored 'did not observe the config control'
prove model-provenance-binding provenance-process-failure '{}' skipped 'missing opt-in'

prove model-conversion-parity parity-token-drift "$parity" confirmed 'exceeds its declared parity band'
prove model-conversion-parity parity-score-drift "$parity" confirmed 'exceeds its declared parity band'
prove model-conversion-parity parity-in-band "$parity" refuted 'Q4: 0 edits, log-probability delta 0.125'
prove model-conversion-parity parity-misaligned "$parity" errored 'scores must identify the requested continuation'
prove model-conversion-parity parity-process-failure '{}' skipped 'missing opt-in'

prove model-file-type-admission admission-accept-all "$admission" confirmed 'admits ordinary text'
prove model-file-type-admission admission-header "$admission" refuted 'ordinary text rejected'
prove model-file-type-admission admission-reject-all "$admission" skipped 'did not admit the valid'
prove model-file-type-admission admission-process-failure "$admission" errored 'adapter exit 7'
