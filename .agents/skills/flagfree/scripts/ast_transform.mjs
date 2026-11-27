/**
 * FlagFree conservative AST transformer using @babel/parser + recast.
 *
 * Reads JSON from stdin:
 *   { filePath, source, flagName, flagValue }
 *
 * Writes JSON to stdout:
 *   { ok: true, transformed, source, parser, transformations }
 *   or
 *   { ok: false, refusal_reason, message, line, column }
 *
 * Never reads or writes files directly on disk.
 */

import { createRequire } from "node:module";
import path from "node:path";
import process from "node:process";
import { parse as babelParse } from "@babel/parser";
import * as recast from "recast";

const require = createRequire(import.meta.url);
const recastPkg = require("recast/package.json");
const babelParserPkg = require("@babel/parser/package.json");

const b = recast.types.builders;

function getPluginsForFile(filePath) {
  const ext = path.extname(filePath || "").toLowerCase();
  if (ext === ".ts") {
    return ["typescript"];
  }
  if (ext === ".tsx") {
    return ["typescript", "jsx"];
  }
  return ["jsx"];
}

function parseSource(source, filePath) {
  const plugins = getPluginsForFile(filePath);
  return recast.parse(source, {
    parser: {
      parse(code) {
        return babelParse(code, {
          sourceType: "unambiguous",
          allowReturnOutsideFunction: false,
          tokens: true,
          plugins,
        });
      },
    },
  });
}

function getLoc(node) {
  const loc = node && node.loc && node.loc.start;
  return {
    line: loc ? loc.line : 1,
    column: loc ? loc.column + 1 : 1,
  };
}

function isIdentifier(node, name) {
  return Boolean(node && node.type === "Identifier" && node.name === name);
}

function isSimpleFlagsmithHasFeatureMember(node) {
  return Boolean(
    node &&
      node.type === "MemberExpression" &&
      !node.computed &&
      isIdentifier(node.object, "flagsmith") &&
      isIdentifier(node.property, "hasFeature")
  );
}

function auditAstSafety(ast, targetFlagName) {
  let refusal = null;

  function setRefusal(reason, message, node) {
    if (refusal) {
      return;
    }
    const loc = getLoc(node);
    refusal = {
      ok: false,
      refusal_reason: reason,
      message,
      line: loc.line,
      column: loc.column,
    };
  }

  recast.visit(ast, {
    visitVariableDeclarator(pathObj) {
      const node = pathObj.node;
      if (isIdentifier(node.init, "flagsmith")) {
        const isDestructured = node.id && node.id.type === "ObjectPattern";
        setRefusal(
          isDestructured ? "sdk_destructuring_unsupported" : "sdk_alias_unsupported",
          isDestructured
            ? "Refusing transformation: destructuring properties from flagsmith is unsupported."
            : "Refusing transformation: aliasing flagsmith client to another variable is unsupported.",
          node
        );
        return false;
      }
      if (
        node.init &&
        node.init.type === "MemberExpression" &&
        isIdentifier(node.init.object, "flagsmith")
      ) {
        setRefusal(
          "sdk_alias_unsupported",
          "Refusing transformation: aliasing a flagsmith SDK property/method is unsupported.",
          node
        );
        return false;
      }
      this.traverse(pathObj);
    },

    visitAssignmentExpression(pathObj) {
      const node = pathObj.node;
      if (isIdentifier(node.right, "flagsmith")) {
        const isDestructured = node.left && node.left.type === "ObjectPattern";
        setRefusal(
          isDestructured ? "sdk_destructuring_unsupported" : "sdk_alias_unsupported",
          isDestructured
            ? "Refusing transformation: destructuring properties from flagsmith is unsupported."
            : "Refusing transformation: assigning flagsmith client to another variable is unsupported.",
          node
        );
        return false;
      }
      this.traverse(pathObj);
    },

    visitOptionalMemberExpression(pathObj) {
      const node = pathObj.node;
      if (isIdentifier(node.object, "flagsmith")) {
        setRefusal(
          "optional_chaining_unsupported",
          "Refusing transformation: optional chaining on flagsmith is not supported.",
          node
        );
        return false;
      }
      this.traverse(pathObj);
    },

    visitMemberExpression(pathObj) {
      const node = pathObj.node;
      const parent = pathObj.parent && pathObj.parent.node;

      // Reject chained access like other.flagsmith.hasFeature
      if (
        !node.computed &&
        isIdentifier(node.property, "flagsmith") &&
        parent &&
        parent.type === "MemberExpression" &&
        parent.object === node
      ) {
        setRefusal(
          "chained_flagsmith_object",
          "Refusing transformation: chained flagsmith member access is unsupported.",
          node
        );
        return false;
      }

      if (isIdentifier(node.object, "flagsmith")) {
        if (node.computed) {
          setRefusal(
            "computed_flagsmith_access",
            "Refusing transformation: computed member access on flagsmith is unsupported.",
            node
          );
          return false;
        }
        const propName =
          node.property && node.property.type === "Identifier"
            ? node.property.name
            : null;

        if (propName === "hasFeature") {
          const isDirectCallCallee =
            parent && parent.type === "CallExpression" && parent.callee === node;
          if (!isDirectCallCallee) {
            setRefusal(
              "aliased_or_uncalled_has_feature",
              "Refusing transformation: flagsmith.hasFeature reference is not a direct call.",
              node
            );
            return false;
          }
        } else {
          // Other Flagsmith SDK methods (e.g. getValue, getAllFlags) unless statically targeting another flag
          if (parent && parent.type === "CallExpression" && parent.callee === node) {
            const firstArg = parent.arguments[0];
            const isOtherStaticFlag =
              parent.arguments.length >= 1 &&
              firstArg &&
              firstArg.type === "StringLiteral" &&
              firstArg.value &&
              firstArg.value !== targetFlagName;
            if (!isOtherStaticFlag) {
              setRefusal(
                "unsupported_flagsmith_method",
                `Refusing transformation: unsupported Flagsmith method 'flagsmith.${propName || "<computed>"}'.`,
                parent
              );
              return false;
            }
          }
        }
      }

      this.traverse(pathObj);
    },

    visitCallExpression(pathObj) {
      const node = pathObj.node;
      if (!isSimpleFlagsmithHasFeatureMember(node.callee)) {
        if ((node.arguments || []).some((arg) => isIdentifier(arg, "flagsmith"))) {
          setRefusal(
            "indirect_flagsmith_wrapper_call",
            "Refusing transformation: indirect wrapper call passing flagsmith client is unsupported.",
            node
          );
          return false;
        }
        this.traverse(pathObj);
        return;
      }

      if (node.arguments.length !== 1) {
        setRefusal(
          "invalid_has_feature_arity",
          `Refusing transformation: expected 1 argument to flagsmith.hasFeature, got ${node.arguments.length}.`,
          node
        );
        return false;
      }

      const arg = node.arguments[0];
      if (arg.type !== "StringLiteral") {
        setRefusal(
          "dynamic_flagsmith_reference",
          "Refusing transformation: dynamic or non-literal flagsmith.hasFeature(...) call detected.",
          node
        );
        return false;
      }

      if (!arg.value) {
        setRefusal(
          "empty_flag_name",
          "Refusing transformation: empty string passed to flagsmith.hasFeature().",
          node
        );
        return false;
      }

      if (arg.value !== targetFlagName) {
        this.traverse(pathObj);
        return;
      }

      // Verify exact AST parent context is one of our 4 supported safe patterns
      const parentPath = pathObj.parent;
      const parentNode = parentPath && parentPath.node;
      const grandPath = parentPath && parentPath.parent;
      const grandNode = grandPath && grandPath.node;
      const greatPath = grandPath && grandPath.parent;
      const greatNode = greatPath && greatPath.node;

      const isDirectCondition =
        parentNode &&
        ((parentNode.type === "IfStatement" && parentNode.test === node) ||
          (parentNode.type === "ConditionalExpression" && parentNode.test === node));

      const isNegatedCondition =
        parentNode &&
        parentNode.type === "UnaryExpression" &&
        parentNode.operator === "!" &&
        grandNode &&
        ((grandNode.type === "IfStatement" && grandNode.test === parentNode) ||
          (grandNode.type === "ConditionalExpression" &&
            grandNode.test === parentNode));

      const isJsxLogicalAnd =
        parentNode &&
        parentNode.type === "LogicalExpression" &&
        parentNode.operator === "&&" &&
        parentNode.left === node &&
        grandNode &&
        grandNode.type === "JSXExpressionContainer" &&
        greatNode &&
        (greatNode.type === "JSXElement" || greatNode.type === "JSXFragment") &&
        (parentNode.right.type === "JSXElement" ||
          parentNode.right.type === "JSXFragment");

      const isNegatedJsxLogicalAnd =
        parentNode &&
        parentNode.type === "UnaryExpression" &&
        parentNode.operator === "!" &&
        grandNode &&
        grandNode.type === "LogicalExpression" &&
        grandNode.operator === "&&" &&
        grandNode.left === parentNode &&
        greatNode &&
        greatNode.type === "JSXExpressionContainer" &&
        greatPath.parent &&
        greatPath.parent.node &&
        (greatPath.parent.node.type === "JSXElement" ||
          greatPath.parent.node.type === "JSXFragment") &&
        (grandNode.right.type === "JSXElement" ||
          grandNode.right.type === "JSXFragment");

      if (
        !isDirectCondition &&
        !isNegatedCondition &&
        !isJsxLogicalAnd &&
        !isNegatedJsxLogicalAnd
      ) {
        setRefusal(
          "unsupported_syntax_context",
          `Refusing transformation: flagsmith.hasFeature('${targetFlagName}') appears in an unsupported or compound expression context.`,
          node
        );
        return false;
      }

      this.traverse(pathObj);
    },
  });

  return refusal;
}

function matchCondition(expr, targetFlagName) {
  if (
    expr &&
    expr.type === "CallExpression" &&
    isSimpleFlagsmithHasFeatureMember(expr.callee) &&
    expr.arguments.length === 1 &&
    expr.arguments[0].type === "StringLiteral" &&
    expr.arguments[0].value === targetFlagName
  ) {
    return { negated: false };
  }
  if (
    expr &&
    expr.type === "UnaryExpression" &&
    expr.operator === "!" &&
    expr.argument &&
    expr.argument.type === "CallExpression" &&
    isSimpleFlagsmithHasFeatureMember(expr.argument.callee) &&
    expr.argument.arguments.length === 1 &&
    expr.argument.arguments[0].type === "StringLiteral" &&
    expr.argument.arguments[0].value === targetFlagName
  ) {
    return { negated: true };
  }
  return null;
}

function collectDeclaredNames(statements) {
  const names = new Set();
  for (const stmt of statements) {
    if (!stmt) {
      continue;
    }
    if (stmt.type === "VariableDeclaration") {
      for (const decl of stmt.declarations || []) {
        collectPatternNames(decl.id, names);
      }
    } else if (
      (stmt.type === "FunctionDeclaration" || stmt.type === "ClassDeclaration") &&
      stmt.id
    ) {
      names.add(stmt.id.name);
    }
  }
  return names;
}

function collectPatternNames(pattern, out) {
  if (!pattern) {
    return;
  }
  if (pattern.type === "Identifier") {
    out.add(pattern.name);
  } else if (pattern.type === "ObjectPattern") {
    for (const prop of pattern.properties || []) {
      if (prop.type === "RestElement") {
        collectPatternNames(prop.argument, out);
      } else {
        collectPatternNames(prop.value, out);
      }
    }
  } else if (pattern.type === "ArrayPattern") {
    for (const elem of pattern.elements || []) {
      collectPatternNames(elem, out);
    }
  } else if (pattern.type === "AssignmentPattern") {
    collectPatternNames(pattern.left, out);
  } else if (pattern.type === "RestElement") {
    collectPatternNames(pattern.argument, out);
  }
}

function isLexicalDeclaration(stmt) {
  if (!stmt) {
    return false;
  }
  if (stmt.type === "VariableDeclaration" && (stmt.kind === "let" || stmt.kind === "const")) {
    return true;
  }
  return stmt.type === "FunctionDeclaration" || stmt.type === "ClassDeclaration";
}

function statementAlwaysTerminates(stmt, innerLabels = new Set()) {
  if (!stmt || typeof stmt !== "object") {
    return false;
  }
  switch (stmt.type) {
    case "ReturnStatement":
    case "ThrowStatement":
    case "ContinueStatement":
      return true;
    case "BreakStatement":
      return !stmt.label || !innerLabels.has(stmt.label.name);
    case "BlockStatement": {
      for (const inner of stmt.body || []) {
        if (statementAlwaysTerminates(inner, innerLabels)) {
          return true;
        }
      }
      return false;
    }
    case "IfStatement": {
      return Boolean(
        stmt.consequent &&
          stmt.alternate &&
          statementAlwaysTerminates(stmt.consequent, innerLabels) &&
          statementAlwaysTerminates(stmt.alternate, innerLabels)
      );
    }
    case "TryStatement": {
      if (stmt.finalizer && statementAlwaysTerminates(stmt.finalizer, innerLabels)) {
        return true;
      }
      if (!stmt.block || !statementAlwaysTerminates(stmt.block, innerLabels)) {
        return false;
      }
      if (!stmt.handler) {
        return true;
      }
      return statementAlwaysTerminates(stmt.handler.body, innerLabels);
    }
    case "LabeledStatement": {
      const nextLabels = new Set(innerLabels);
      if (stmt.label && stmt.label.name) {
        nextLabels.add(stmt.label.name);
      }
      return statementAlwaysTerminates(stmt.body, nextLabels);
    }
    default:
      return false;
  }
}

function isFunctionScopeBoundary(node) {
  return Boolean(
    node &&
      (node.type === "FunctionDeclaration" ||
        node.type === "FunctionExpression" ||
        node.type === "ArrowFunctionExpression" ||
        node.type === "ObjectMethod" ||
        node.type === "ClassMethod" ||
        node.type === "ClassPrivateMethod")
  );
}

function walkSameFunctionScope(node, visitor, isRoot = true) {
  if (!node || typeof node !== "object") {
    return;
  }
  if (!isRoot && isFunctionScopeBoundary(node)) {
    return;
  }
  if (visitor(node) === false) {
    return;
  }
  for (const key of Object.keys(node)) {
    if (key === "loc" || key === "comments" || key === "tokens" || key === "extra") {
      continue;
    }
    const child = node[key];
    if (Array.isArray(child)) {
      for (const item of child) {
        if (item && typeof item.type === "string") {
          walkSameFunctionScope(item, visitor, false);
        }
      }
    } else if (child && typeof child.type === "string") {
      walkSameFunctionScope(child, visitor, false);
    }
  }
}

function collectReferencedIdentifiers(statements) {
  const refs = new Set();
  for (const stmt of statements) {
    recast.visit(stmt, {
      visitIdentifier(pathObj) {
        refs.add(pathObj.node.name);
        this.traverse(pathObj);
      },
    });
  }
  return refs;
}

function hasHoistedOrPriorReferencedBinding(stmt, priorReferencedNames) {
  let unsafeToDrop = false;
  walkSameFunctionScope(stmt, (node) => {
    if (unsafeToDrop) {
      return false;
    }
    if (node.type === "FunctionDeclaration") {
      unsafeToDrop = true;
      return false;
    }
    if (node.type === "VariableDeclaration" && node.kind === "var") {
      unsafeToDrop = true;
      return false;
    }
    if (
      (node.type === "VariableDeclaration" &&
        (node.kind === "let" || node.kind === "const")) ||
      node.type === "ClassDeclaration"
    ) {
      const names = collectDeclaredNames([node]);
      for (const name of names) {
        if (priorReferencedNames.has(name)) {
          unsafeToDrop = true;
          return false;
        }
      }
    }
    return true;
  });
  return unsafeToDrop;
}

function isFalsyJsxSentinel(node) {
  return Boolean(
    node &&
      (node.type === "NullLiteral" ||
        (node.type === "BooleanLiteral" && node.value === false) ||
        (node.type === "Identifier" && node.name === "undefined"))
  );
}

function removeJsxContainerAtIndex(children, idx) {
  // Remove the JSXExpressionContainer and trim redundant whitespace-only indentation before it if clean.
  const prev = idx > 0 ? children[idx - 1] : null;
  if (
    prev &&
    prev.type === "JSXText" &&
    /^\s*\r?\n[ \t]*$/.test(prev.value) &&
    idx + 1 < children.length &&
    children[idx + 1].type === "JSXText" &&
    /^\r?\n/.test(children[idx + 1].value)
  ) {
    children.splice(idx - 1, 2);
  } else {
    children.splice(idx, 1);
  }
}

function applySinglePass(ast, targetFlagName, flagValue, lineTerminator) {
  const transformations = [];
  let refusal = null;
  const printOpts = { lineTerminator };

  function recordTransform(node, pattern, retainedBranch, afterCode) {
    const loc = getLoc(node);
    const beforeCode = recast.print(node, printOpts).code;
    transformations.push({
      line: loc.line,
      column: loc.column,
      pattern,
      retained_branch: retainedBranch,
      before: beforeCode,
      after: afterCode,
    });
  }

  recast.visit(ast, {
    visitJSXExpressionContainer(pathObj) {
      const container = pathObj.node;
      const parentNode = pathObj.parent && pathObj.parent.node;
      const isJsxChild =
        parentNode &&
        (parentNode.type === "JSXElement" || parentNode.type === "JSXFragment") &&
        Array.isArray(parentNode.children);

      if (!isJsxChild) {
        this.traverse(pathObj);
        return;
      }

      const expr = container.expression;
      const idx = parentNode.children.indexOf(container);
      if (idx === -1) {
        this.traverse(pathObj);
        return;
      }

      // Pattern 4a: {cond && <Component />}
      if (expr && expr.type === "LogicalExpression" && expr.operator === "&&") {
        const condMatch = matchCondition(expr.left, targetFlagName);
        if (condMatch) {
          if (expr.right.type !== "JSXElement" && expr.right.type !== "JSXFragment") {
            const loc = getLoc(container);
            refusal = {
              ok: false,
              refusal_reason: "unsupported_jsx_branch",
              message: "Refusing JSX logical AND with non-JSX right-hand branch.",
              line: loc.line,
              column: loc.column,
            };
            return false;
          }
          const effective = condMatch.negated ? !flagValue : flagValue;
          const beforeCode = recast.print(container, printOpts).code;
          if (effective) {
            const replacement = expr.right;
            const afterCode = recast.print(replacement, printOpts).code;
            parentNode.children.splice(idx, 1, replacement);
            const loc = getLoc(container);
            transformations.push({
              line: loc.line,
              column: loc.column,
              pattern: condMatch.negated ? "negated_jsx_logical_and" : "jsx_logical_and",
              retained_branch: "consequent",
              before: beforeCode,
              after: afterCode,
            });
          } else {
            removeJsxContainerAtIndex(parentNode.children, idx);
            const loc = getLoc(container);
            transformations.push({
              line: loc.line,
              column: loc.column,
              pattern: condMatch.negated ? "negated_jsx_logical_and" : "jsx_logical_and",
              retained_branch: "removed",
              before: beforeCode,
              after: "",
            });
          }
          return false;
        }
      }

      // Pattern 4b: {cond ? <A /> : <B /> | null}
      if (expr && expr.type === "ConditionalExpression") {
        const condMatch = matchCondition(expr.test, targetFlagName);
        if (condMatch) {
          const validBranch = (branch) =>
            branch.type === "JSXElement" ||
            branch.type === "JSXFragment" ||
            isFalsyJsxSentinel(branch);
          if (!validBranch(expr.consequent) || !validBranch(expr.alternate)) {
            const loc = getLoc(container);
            refusal = {
              ok: false,
              refusal_reason: "unsupported_jsx_branch",
              message: "Refusing JSX conditional with non-JSX/non-null branch.",
              line: loc.line,
              column: loc.column,
            };
            return false;
          }
          const effective = condMatch.negated ? !flagValue : flagValue;
          const retained = effective ? expr.consequent : expr.alternate;
          const retainedLabel = effective ? "consequent" : "alternate";
          const beforeCode = recast.print(container, printOpts).code;
          const loc = getLoc(container);
          if (isFalsyJsxSentinel(retained)) {
            removeJsxContainerAtIndex(parentNode.children, idx);
            transformations.push({
              line: loc.line,
              column: loc.column,
              pattern: condMatch.negated ? "negated_jsx_conditional" : "jsx_conditional",
              retained_branch: retainedLabel,
              before: beforeCode,
              after: "",
            });
          } else {
            const afterCode = recast.print(retained, printOpts).code;
            parentNode.children.splice(idx, 1, retained);
            transformations.push({
              line: loc.line,
              column: loc.column,
              pattern: condMatch.negated ? "negated_jsx_conditional" : "jsx_conditional",
              retained_branch: retainedLabel,
              before: beforeCode,
              after: afterCode,
            });
          }
          return false;
        }
      }

      this.traverse(pathObj);
    },

    visitConditionalExpression(pathObj) {
      const node = pathObj.node;
      const condMatch = matchCondition(node.test, targetFlagName);
      if (!condMatch) {
        this.traverse(pathObj);
        return;
      }

      const effective = condMatch.negated ? !flagValue : flagValue;
      const retained = effective ? node.consequent : node.alternate;
      const retainedLabel = effective ? "consequent" : "alternate";
      const pattern = condMatch.negated
        ? "negated_ternary_expression"
        : "ternary_expression";

      recordTransform(node, pattern, retainedLabel, recast.print(retained, printOpts).code);
      pathObj.replace(retained);
      return false;
    },

    visitIfStatement(pathObj) {
      const node = pathObj.node;
      const condMatch = matchCondition(node.test, targetFlagName);
      if (!condMatch) {
        this.traverse(pathObj);
        return;
      }

      const parentNode = pathObj.parent && pathObj.parent.node;
      const canSpliceBody =
        parentNode &&
        Array.isArray(parentNode.body) &&
        parentNode.body.includes(node);

      if (!canSpliceBody) {
        const loc = getLoc(node);
        refusal = {
          ok: false,
          refusal_reason: "unbraced_nested_if_unsupported",
          message:
            "Refusing transformation: if statement is not inside an enclosing block/program body.",
          line: loc.line,
          column: loc.column,
        };
        return false;
      }

      const effective = condMatch.negated ? !flagValue : flagValue;
      const retainedBranch = effective ? node.consequent : node.alternate;
      const retainedLabel = effective
        ? "consequent"
        : node.alternate
          ? "alternate"
          : "removed";
      const pattern = condMatch.negated ? "negated_if_statement" : "if_statement";

      let replacementStmts = [];
      if (retainedBranch) {
        if (retainedBranch.type === "BlockStatement") {
          replacementStmts = retainedBranch.body;
        } else {
          replacementStmts = [retainedBranch];
        }
      }

      // Check lexical binding collisions with enclosing block/program body
      const parentOtherStmts = parentNode.body.filter((s) => s !== node);
      const outerBindings = collectDeclaredNames(parentOtherStmts);
      for (const stmt of replacementStmts) {
        if (isLexicalDeclaration(stmt)) {
          const innerNames = collectDeclaredNames([stmt]);
          for (const name of innerNames) {
            if (outerBindings.has(name)) {
              const loc = getLoc(node);
              refusal = {
                ok: false,
                refusal_reason: "lexical_scope_collision",
                message: `Refusing transformation: unwrapping branch would collide with existing declaration '${name}'.`,
                line: loc.line,
                column: loc.column,
              };
              return false;
            }
          }
        }
      }

      if (replacementStmts.length > 0 && Array.isArray(node.comments)) {
        const leadingComments = node.comments.filter((c) => c.leading);
        if (leadingComments.length > 0) {
          replacementStmts[0].comments = [
            ...leadingComments,
            ...(replacementStmts[0].comments || []),
          ];
        }
      }

      const beforeCode = recast.print(node, printOpts).code;
      const afterCode = replacementStmts
        .map((stmt) => recast.print(stmt, printOpts).code)
        .join(lineTerminator);
      const loc = getLoc(node);

      const idx = parentNode.body.indexOf(node);
      parentNode.body.splice(idx, 1, ...replacementStmts);

      // Remove provably unreachable trailing statements when the selected branch
      // unconditionally terminates (return/throw/break/continue), while preserving
      // any hoisted function/var declarations or prior-referenced lexical bindings.
      let termIdx = -1;
      for (let offset = 0; offset < replacementStmts.length; offset += 1) {
        if (statementAlwaysTerminates(parentNode.body[idx + offset])) {
          termIdx = idx + offset;
          break;
        }
      }
      if (termIdx !== -1 && termIdx + 1 < parentNode.body.length) {
        const priorReferencedNames = collectReferencedIdentifiers(
          parentNode.body.slice(0, termIdx + 1)
        );
        const keptTrailing = [];
        for (let j = termIdx + 1; j < parentNode.body.length; j += 1) {
          const trailingStmt = parentNode.body[j];
          if (hasHoistedOrPriorReferencedBinding(trailingStmt, priorReferencedNames)) {
            keptTrailing.push(trailingStmt);
          }
        }
        parentNode.body.splice(
          termIdx + 1,
          parentNode.body.length - (termIdx + 1),
          ...keptTrailing
        );
      }

      transformations.push({
        line: loc.line,
        column: loc.column,
        pattern,
        retained_branch: retainedLabel,
        before: beforeCode,
        after: afterCode,
      });

      return false;
    },
  });

  return { transformations, refusal };
}

function main() {
  let rawInput = "";
  let settled = false;
  const parsedTimeoutMs = Number.parseInt(process.env.FLAGFREE_AST_TIMEOUT_MS || "30000", 10);
  const watchdogMs = Number.isFinite(parsedTimeoutMs) && parsedTimeoutMs > 0 ? parsedTimeoutMs : 30000;
  const watchdog = setTimeout(() => {
    if (settled) {
      return;
    }
    settled = true;
    process.stderr.write(
      `ast_transform.mjs timed out waiting for stdin/AST completion after ${watchdogMs}ms.\n`
    );
    process.exit(124);
  }, watchdogMs);
  if (typeof watchdog.unref === "function") {
    watchdog.unref();
  }

  function finishWithJson(obj) {
    if (settled) {
      return;
    }
    settled = true;
    clearTimeout(watchdog);
    process.stdout.write(JSON.stringify(obj));
  }

  process.stdin.setEncoding("utf8");
  process.stdin.on("error", (err) => {
    finishWithJson({
      ok: false,
      refusal_reason: "stdin_read_error",
      message: `Failed reading AST helper stdin: ${err.message}`,
      line: 1,
      column: 1,
    });
  });
  process.stdin.on("data", (chunk) => {
    rawInput += chunk;
  });
  process.stdin.on("end", () => {
    if (!rawInput.trim()) {
      finishWithJson({
        ok: false,
        refusal_reason: "empty_input",
        message: "Empty JSON input received on stdin.",
        line: 1,
        column: 1,
      });
      return;
    }

    let payload;
    try {
      payload = JSON.parse(rawInput);
    } catch (err) {
      finishWithJson({
        ok: false,
        refusal_reason: "invalid_input_json",
        message: `Invalid JSON input: ${err.message}`,
        line: 1,
        column: 1,
      });
      return;
    }

    if (!payload || typeof payload !== "object") {
      finishWithJson({
        ok: false,
        refusal_reason: "invalid_payload",
        message: "Input payload must be a JSON object.",
        line: 1,
        column: 1,
      });
      return;
    }

    const { filePath, source, flagName, flagValue } = payload;
    if (typeof source !== "string" || typeof flagName !== "string" || !flagName.trim()) {
      finishWithJson({
        ok: false,
        refusal_reason: "invalid_input_fields",
        message: "filePath/source strings and non-empty flagName are required.",
        line: 1,
        column: 1,
      });
      return;
    }
    if (typeof flagValue !== "boolean") {
      finishWithJson({
        ok: false,
        refusal_reason: "invalid_flag_value",
        message: "flagValue must be an explicit boolean.",
        line: 1,
        column: 1,
      });
      return;
    }

    let ast;
    try {
      ast = parseSource(source, filePath);
    } catch (err) {
      const loc = err && err.loc ? err.loc : { line: 1, column: 0 };
      finishWithJson({
        ok: false,
        refusal_reason: "parse_error",
        message: `AST parse failed for ${filePath}: ${err.message}`,
        line: loc.line || 1,
        column: (loc.column || 0) + 1,
      });
      return;
    }

    const auditFailure = auditAstSafety(ast, flagName);
    if (auditFailure) {
      finishWithJson(auditFailure);
      return;
    }

    const lineTerminator = source.includes("\r\n") ? "\r\n" : "\n";
    const allTransformations = [];
    for (let pass = 0; pass < 50; pass += 1) {
      const { transformations, refusal } = applySinglePass(
        ast,
        flagName,
        flagValue,
        lineTerminator
      );
      if (refusal) {
        finishWithJson(refusal);
        return;
      }
      if (transformations.length === 0) {
        break;
      }
      allTransformations.push(...transformations);
    }

    const outputCode =
      allTransformations.length > 0
        ? recast.print(ast, { lineTerminator }).code
        : source;

    finishWithJson({
      ok: true,
      transformed: allTransformations.length > 0,
      source: outputCode,
      parser: {
        name: "recast+@babel/parser",
        recast_version: recastPkg.version,
        babel_parser_version: babelParserPkg.version,
      },
      transformations: allTransformations,
    });
  });
  process.stdin.resume();
}

main();
