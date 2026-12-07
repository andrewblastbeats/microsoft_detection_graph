# ADR: Separate canonical normalization from graph construction

Decision: Keep provider-specific normalization (Sentinel, Defender) separate from
the graph-building and analytics logic.

Rationale:
- Preserves a clean domain boundary: providers translate vendor payloads into a
  small, stable canonical model (`DetectionRule`).
- Graph construction and ATT&CK resolution operate on canonical data and are
  therefore product-agnostic and easier to test.
- Avoids accidental inference of relationships (e.g., tactic->technique) from
  vendor fields that do not carry that semantic mapping.

Consequences:
- Adding new providers only requires implementing normalization into
  `DetectionRule` objects; the rest of the system can reuse existing builders,
  exporters, and analytics.
