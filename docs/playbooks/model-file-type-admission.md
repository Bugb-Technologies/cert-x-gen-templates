# Model file-type admission

A model loader should distinguish a supported model from an ordinary document
given the same filename. Feed a complete one-tensor SafeTensors fixture and a
plain-text document through the loader's admission interface. Repeat the valid
input to verify that the observed decision applies to the rejection control.

```mermaid
flowchart TD
    A[CLI loader adapter and format] --> B{Opted in?}
    B -- No --> S[SKIP]
    B -- Yes --> C{Valid control admitted?}
    C -- No --> S
    C -- Yes --> D[Read ordinary text decision and repeat valid control]
    D --> E{Valid response and repeat admitted?}
    E -- No --> H[ERROR]
    E -- Yes --> F{Ordinary text admitted?}
    F -- Yes --> G[CONFIRMED]
    F -- No --> R[REFUTED]
```

| Approach | Evidence |
| --- | --- |
| Suffix check | Shows that a path follows the expected naming convention. |
| Standalone format validator | Shows how a reference validator classifies the file contents. |
| `model-file-type-admission` | Shows how the target loader classifies valid and ordinary non-model files at the same path. |

The loader may apply its own dispatch and admission rules. Invoking its CLI
adapter shows the decision that callers of that interface observe.
Use the [template and adapter example](../../templates/ai/ml/README.md#model-file-type-admission)
or run the [synthetic proof](../../fixtures/model-file-probes/prove.sh).
