# DPWR Prototype — `dpwr_prototype_poc.py`

**Decision Provenance Guided Workflow Repair (DPWR)**  
Proof-of-concept implementation accompanying the IEEE short paper:  
*"Decision Provenance Guided Workflow Repair: A Framework for Policy-Auditable and Reusable Recovery"*

---

## What This Is

This prototype demonstrates the core claims of the DPWR framework:

1. **Policy state can be frozen at decision time** — each repair event records the full policy bundle (SHA-256 hashed), not just a version string.
2. **Frozen snapshots enable cross-version reuse** — a prior decision made under π v1.0 can be safely reused under π v2.0, provided the stored operator is still authorised.
3. **Post-hoc audit is possible without querying a live policy store** — `AUDIT(nₐ, π_current)` is computed entirely from the frozen DPS in the DPG node.
4. **Conflict detection escalates to HITL conservatively** — intra-bundle conflicts, partial updates, and version drift are all handled by Algorithm 1 Step 0.

---

## Requirements

```
Python 3.8+
matplotlib    (for figure generation; optional — skipped gracefully if absent)
PyYAML        (for Airflow DAG spec parsing; optional — falls back to dict)
```

Install optional dependencies:

```bash
pip install matplotlib pyyaml
```

No other external packages required.

---

## Running the Prototype

```bash
python dpwr_prototype_8.py
```

This runs the full simulation and produces:

| Output | Description |
|---|---|
| Console log | 30-decision fault trace, per-decision audit results, retro-audit demo |
| `fig1_dpwr_lifecycle.pdf` | Clean 5-box DPWR lifecycle flowchart |
| `fig2_reuse_curve.pdf` | Cumulative reuse rate over 30 decisions (used in paper Fig. 2) |

**Expected runtime:** < 2 seconds.  
**Expected console output:** ~120 lines covering policy summary, conflict demo, decision log, retro-audit, reuse edges, aggregate results, and baseline comparison.

---

## Key Outputs (what the numbers mean)

```
DPWR                 : 63% reuse,  30/30 audits,   0% secondary failure
Versioned-log retry  : 33% reuse,   0/30 audits,  ~9% secondary failure
Policy-aware retry   :  0% reuse,   0/30 audits, ~14% secondary failure
Retry-only           :  0% reuse,   N/A audits,  ~43% secondary failure
```

These match Table 2 in the paper exactly.

---

## Code Structure

```
dpwr_prototype_8.py
│
├── Data
│   ├── AIRFLOW_DAG_YAML        Airflow 2.x-compatible YAML DAG specification
│   ├── POLICY_V1               OPA-format policy bundle v1.0 (rho1+rho2 for transient)
│   ├── POLICY_V2               OPA-format policy bundle v2.0 (rho1 only for transient)
│   ├── POLICY_CONFLICT_DEMO    Deliberately conflicting bundle (triggers Step 0)
│   └── FAULT_TRACE             30-decision (task, fault, policy, operator) trace
│
├── Core Classes
│   ├── DPGNode                 The (κ, π, ρ, ω) tuple — core DPS artifact
│   │   ├── pi_hash()           SHA-256 fingerprint of the frozen policy bundle
│   │   └── serialised_size_bytes()  JSON serialisation size in bytes
│   └── DPG                     Decision Provenance Graph
│       ├── record()            Write a (κ, π, ρ, ω) node; optionally add reuse edge
│       ├── query()             Algorithm 1 — policy-contextual retrieval
│       ├── audit()             AUDIT(nₐ, π_c) — compliance check at decision time and retroactively
│       ├── _has_conflicting_rules()  Step 0 conflict detector
│       ├── _context_similarity()    Weighted similarity: 0.6·𝟙[fault] + 0.4·𝟙[task]
│       ├── _is_authorised()    Checks ρ ∈ auth(π, fault_type)
│       ├── select_operator()   First authorised operator for a fault type
│       └── get_authorised_ops()  Full authorised set for a fault type
│
├── Simulation
│   ├── run_simulation()                  Main 30-decision DPWR trace
│   ├── simulate_baselines()              Policy-aware retry + retry-only (300×10 reps)
│   └── simulate_versioned_log_retry_baseline()  Versioned-log retry (100×10×3 phases)
│
└── Figures
    ├── generate_lifecycle_figure()       fig1_dpwr_lifecycle.pdf
    └── generate_reuse_curve()            fig2_reuse_curve.pdf
```

---

## Algorithm 1 — How `DPG.query()` Works

```
INPUT:  kappa_new   (current fault context)
        pi_current  (active policy bundle)
        threshold   (similarity threshold, default 1.0 = exact match)

Step 0  If pi_current has conflicting rules for kappa_new.fault_type:
          → escalate to HITL, return NIL

Step 1  C = { n ∈ DPG | context_match(n.κ, κ_new) ≥ threshold
                       AND n.ρ ∈ auth(π_current, fault_type) }

Step 2  If C = ∅:
          → escalate to HITL, return NIL

Step 3  return argmax_{n ∈ C} 𝟙[n.ω = success]
          (most recent successful match)
```

The **similarity function** is:

```
sim(κ_a, κ_b) = 0.6 · 𝟙[fault_type match] + 0.4 · 𝟙[task match]
```

At `threshold=1.0` (default) this is equivalent to exact equality on both fields.  
At `threshold < 1.0`, partial matches are allowed — see paper §VII Limitations.

---

## Policy Conflict Handling

Three scenarios all escalate conservatively to HITL (Step 0):

| Scenario | Description |
|---|---|
| **Intra-bundle conflict** | Two rules in the same bundle cover the same fault type with different `authorised` sets |
| **Partial update** | A rule is added mid-rolling-deploy, creating a transient ambiguous state |
| **Version drift** | Stored `nₐ.π ≠ π_current`; cross-version reuse is safe only if `nₐ.ρ ∈ auth(π_current)` — handled by Step 1, not Step 0 |

When bundles from divergent policy sources partially overlap (same fault type, different auth sets), DPWR takes the **intersection** as a most-restrictive-wins merge. An empty intersection triggers HITL — this is a safety invariant, not a fallback.

---

## Audit Function

```python
dpg.audit(node, pi_retro=POLICY_V2)
```

Returns a dict with:

| Field | Meaning |
|---|---|
| `compliant_at_decision_time` | `ρ ∈ auth(nₐ.π)` — was the decision compliant when made? |
| `compliant_under_retro_pi` | `ρ ∈ auth(π_retro)` — would it be compliant under a later policy? |
| `pi_version` | Version of the frozen policy snapshot |
| `pi_hash` | First 12 hex chars of SHA-256 of the frozen policy bundle |

The retro-audit demo in `run_simulation()` shows that decision d2 (`build`, `transient`, `rho2`) passes under π v1.0 but is **flagged** under π v2.0 — undetectable without the frozen DPS.

---

## The Causal Reuse Edge

When `DPG.query()` finds a reusable prior decision, `DPG.record()` writes a **typed `reuse` edge** pointing from the matched node to the new node:

```
d2  --[reuse]-->  d12   (recorded at query time; source policy frozen in d2)
```

This edge is created **at retrieval time** by Algorithm 1. It cannot be appended to a flat audit log post-hoc because the matching decision (which prior node was selected, and under which policy it was queried) is only known at the moment of retrieval. This is the key architectural difference from "bundle in log" approaches (see Table I in the paper).

---

## Overhead Measurements

From `run_simulation()`:

| Metric | Value |
|---|---|
| Mean query latency | ~0.006 ms |
| Max query latency | < 0.1 ms |
| Mean node size (JSON) | ~959 B |
| 30-node DPG total size | ~28.1 KB |

---

## File Naming Convention

Each paper revision produces a new numbered set of files:

```
ieee_body_N.tex                                   LaTeX paper body
ieee_wrapper_N.tex / ieee_wrapper_N.pdf           LaTeX wrapper + compiled PDF
Decision_Provenance_Guided_Workflow_Repair_IEEE_N.md   Markdown version
```

The current stable revision is **12** (`ieee_wrapper_12.pdf`).

---

## Citation

If you use this prototype, please cite the accompanying paper:

> R. Chowdhury, "Decision Provenance Guided Workflow Repair: A Framework for Policy-Auditable and Reusable Recovery," *IEEE IRI 2026* (short paper), 2026.
