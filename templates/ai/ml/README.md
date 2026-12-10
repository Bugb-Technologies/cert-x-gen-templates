# Model-file CLI probes

Use `cxg` built from `cert-x-gen` commit `eecf7f4` or a later revision that
includes it. This is a post-v1.9.2 requirement for typed `--context`. The proofs
ran on `81a1c7a`. The scripts require Bash and Python 3.

Run each template against a trusted local adapter for the evaluator, inference
runtime, or loader under test. The adapter runs offline against synthetic inputs,
emits one JSON object on stdout, and returns zero for a valid response. Each call
has a four-second budget and a fresh scratch home. The adapter receives a minimal
environment with the system `PATH`, so use absolute paths to invoke any additional
tools. Keep the checkout layout when selecting an individual template because
it sources the CLI baseline runtime.

Each template declares `confirmed` when it observes the named defect, `refuted`
when the controls pass and the defect is absent in the tested inputs, `skipped`
when the opt-in context or required surface is absent, and `errored` when input,
the adapter, or a control fails. Only `confirmed` creates a finding.

Run the commands below from the repository root. Replace each adapter path with
your executable. To run the synthetic fixtures for all three templates, use
`CXG=/absolute/path/to/cxg fixtures/model-file-probes/prove.sh`.

## Evaluation manifest provenance binding

[`model-provenance-binding.sh`](model-provenance-binding.sh) calls the adapter
with a synthetic checkpoint directory containing `model.safetensors` and
`config.json`. Have the adapter invoke the evaluator's manifest writer and then
print the manifest JSON. Pass `identity_path` as an array of object keys selecting
the stable identity shared by the weights and the config, such as a content-derived
evaluation ID or a map of input digests. This projection excludes timestamps and
run IDs unrelated to the evaluator's input identity.

The template changes one tensor value at the same path, size, and mtime, then
tests an independent config-only change and repeats the baseline. The selected
identity must react to the config control and stay stable on identical inputs.
The finding records the two synthetic weight digests. A refutation establishes
that the selected identity distinguished this pair.

```sh
cxg scan --disable-update-check --no-author \
  --scope cli:///absolute/path/to/manifest-adapter \
  --templates "$PWD/templates/ai/ml/model-provenance-binding.sh" \
  --context '{"model_provenance":{"identity_path":["manifest","identity"]}}'
```

See the [provenance playbook](../../../docs/playbooks/model-provenance-binding.md).

## Conversion parity

[`model-conversion-parity.sh`](model-conversion-parity.sh) calls the adapter with
one argument (`BF16`, `Q8`, or `Q4`). Use synthetic variants of one model with a
shared tokenizer. The adapter reads a JSON object from stdin with `prompt`,
`max_tokens`, `temperature` fixed at zero, and `seed` fixed at one.

Return `tokens` as the greedy continuation token IDs, `scored_tokens` as the
token IDs being scored, and `logprobs` as their natural log probabilities in
order. For BF16, score the greedy continuation. For Q8 and Q4 the request includes
`reference_tokens`, the BF16 continuation. Score those tokens by teacher forcing
under the same prompt, even when the converted model generates different tokens.

Each precision runs twice. Repeats must match in token IDs and stay within
`1e-6` in per-token scores. The template measures Levenshtein distance between
greedy sequences and the maximum absolute log-probability delta on the reference
sequence. Either measurement exceeding its inclusive limit confirms drift.
`max_tokens` defaults to eight and accepts integers from one to 64.

```sh
cxg scan --disable-update-check --no-author \
  --scope cli:///absolute/path/to/decoder-adapter \
  --templates "$PWD/templates/ai/ml/model-conversion-parity.sh" \
  --context '{"model_parity":{"prompt":"Continue the synthetic sequence.","max_tokens":4,"max_token_edits":0,"max_logprob_delta":0.125}}'
```

See the [parity playbook](../../../docs/playbooks/model-conversion-parity.md).

## Model file-type admission

[`model-file-type-admission.sh`](model-file-type-admission.sh) calls the adapter
with the absolute path to a synthetic file. Have the adapter invoke the loader's
admission check and return `{"accepted":true}` on success or `{"accepted":false}`
on its documented rejection. Unexpected process failures produce `errored`.
The template passes a valid one-tensor SafeTensors file, ordinary text with the
same name, and the original valid file again. The file-type defect confirms only
when the adapter admits both the ordinary text and the two valid controls.

```sh
cxg scan --disable-update-check --no-author \
  --scope cli:///absolute/path/to/loader-adapter \
  --templates "$PWD/templates/ai/ml/model-file-type-admission.sh" \
  --context '{"model_admission":{"format":"safetensors"}}'
```

See the [file-type admission playbook](../../../docs/playbooks/model-file-type-admission.md).
