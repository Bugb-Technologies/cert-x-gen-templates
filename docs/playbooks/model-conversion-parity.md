# Model conversion parity

A release gate can set a tolerance for decode drift on a prompt. Run the same
greedy decode on a reference BF16 model and its Q8 and Q4 conversions. Token edit
distance measures output drift. Scoring the BF16 continuation on all three
variants makes the log-probability comparison meaningful when their greedy
outputs diverge.

```mermaid
flowchart TD
    A[CLI adapter and parity limits] --> B{Opted in?}
    B -- No --> S[SKIP]
    B -- Yes --> C[Repeat greedy decoding at BF16, Q8 and Q4]
    C --> D{Stable repeats and aligned scores?}
    D -- No --> E[ERROR]
    D -- Yes --> F{Any measurement above its limit?}
    F -- Yes --> G[CONFIRMED]
    F -- No --> R[REFUTED]
```

| Approach | Evidence |
| --- | --- |
| Checkpoint digest comparison | Shows whether two model files contain identical bytes. |
| Completion-text diff | Shows where rendered completions differ on a prompt. |
| `model-conversion-parity` | Measures token edits and score drift against declared limits after verifying repeatability. |

File metadata identifies precision. Running the decoder measures the effect of
conversion on one declared prompt and decode configuration.
Use the [template and adapter example](../../templates/ai/ml/README.md#conversion-parity)
or run the [synthetic proof](../../fixtures/model-file-probes/prove.sh).
