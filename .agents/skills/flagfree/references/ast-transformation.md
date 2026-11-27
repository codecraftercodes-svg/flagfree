# FlagFree AST Transformation Engine (`transform.py`)

## Selected Parser & Version
- **Engine**: `recast@0.24.3` + `@babel/parser@8.1.3` (via Node.js helper [ast_transform.mjs](../scripts/ast_transform.mjs)), the same AST + format-preserving printer stack used by `jscodeshift`.
- **Why Selected**:
  - Parses real JavaScript, JSX, TypeScript, and TSX syntax into a full Babel AST rather than relying on fragile regex or token heuristics.
  - `recast` tracks original source token slices and comments per AST node and reprints only modified subtrees, preserving surrounding formatting, indentation, quotes, and comments.

## Supported Syntax & Transformations
1. `if (flagsmith.hasFeature("flag_name")) { ... } [else { ... }]` (including `else if` alternates), safely pruning provably unreachable trailing statements when the selected branch unconditionally terminates (`return`, `throw`, `break`, `continue`) while preserving hoisted `function`/`var` or prior-referenced lexical declarations.
2. Negated static checks (`!flagsmith.hasFeature("flag_name")`) in `if`, ternary, and JSX child conditionals.
3. Simple ternary expressions (`flagsmith.hasFeature("flag_name") ? consequent : alternate`).
4. Simple JSX child conditional rendering (`{flagsmith.hasFeature("flag_name") && <Component />}` and `{flagsmith.hasFeature("flag_name") ? <A /> : <B />}` / `null`).
5. File extensions: `.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`.

## Unsupported / Refused Syntax & Safety Refusals
- Dynamic calls (`flagsmith.hasFeature(flagName)`, template literals, computed expressions).
- Compound or non-branching expressions (`flagsmith.hasFeature("a") && other()`, `const x = flagsmith.hasFeature("a")`, JSX attribute expressions).
- Optional chaining (`flagsmith?.hasFeature(...)`), chained receivers (`other.flagsmith.hasFeature(...)`), or uncalled references (`const fn = flagsmith.hasFeature`).
- Lexical scope collisions when unwrapping an `if` block containing `let`/`const`/`class`/`function` into an enclosing scope that already declares the same identifier.
- Unknown `environment_flag.enabled`, conflicting `project_feature.enabled` vs `environment_flag.enabled`, nonzero `segment_overrides` or `identity_overrides`, or non-`"standard"` (multivariate) flags.

## Reproducibility & Installation
Pinned dependencies are declared in [package.json](../scripts/package.json) and locked in [package-lock.json](../scripts/package-lock.json). Restore with:

```powershell
Push-Location ".agents/skills/flagfree/scripts"
npm ci
Pop-Location
```

`node_modules/` is excluded via `.gitignore`.
