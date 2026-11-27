# FlagFree Integrated Demo Sample App

Deterministic sample JavaScript repository used by `demo/run_demo.py`:

- `legacy_promo` (`src/promo.js`): eligible for safe AST cleanup and post-merge archival.
- `keep_checkout_banner` (`src/checkout.js`): actively used feature that must remain `KEEP`.
- `ambiguous_experiment` (Flagsmith metadata with `segment_overrides: 1` and `code_references: 2`, zero static matches): classified `REVIEW`.
