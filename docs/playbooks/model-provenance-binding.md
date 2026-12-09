# Evaluation manifest provenance binding

An evaluation gate can attach results to a recorded identity. This check tests
whether that identity distinguishes two synthetic checkpoints with different
weights held at the same path, file size, and mtime. An independent config
change establishes that the selected manifest identity reflects at least one
input. Repeating the baseline establishes that the field is stable.

```mermaid
flowchart TD
    A[CLI adapter and identity path] --> B{Opted in?}
    B -- No --> S[SKIP]
    B -- Yes --> C[Read baseline, weight-only, config-only and restored identities]
    C --> D{Config changes identity and restored run matches?}
    D -- No --> E[ERROR]
    D -- Yes --> F{Does the weight change alter identity?}
    F -- Yes --> R[REFUTED]
    F -- No --> G[CONFIRMED]
```

| Approach | Evidence |
| --- | --- |
| `sha256sum` | Shows whether the local weight bytes changed. |
| Manifest schema validation | Shows whether the manifest contains the expected identity fields. |
| `model-provenance-binding` | Shows whether the evaluator records a distinct identity for this weight change, with configuration and replay controls. |

The manifest writer is the source of the observable result. Running it catches
identity construction performed in a dependency or conditioned on file type.
Use the [template and adapter example](../../templates/ai/ml/README.md#evaluation-manifest-provenance-binding)
or run the [synthetic proof](../../fixtures/model-file-probes/prove.sh).
