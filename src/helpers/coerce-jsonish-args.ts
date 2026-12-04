import { z } from "zod";
import type { ZodRawShapeCompat } from "@modelcontextprotocol/sdk/server/zod-compat.js";

// Some MCP clients serialize a complex tool argument as a JSON *string* instead
// of a JSON array/object — e.g. Cowork sends
//   manualJournalLines: "[{\"lineAmount\":5,...},...]"
// to create-manual-journal, which the array schema (correctly, by the letter of
// it) rejects with "Expected array, received string at manualJournalLines". The
// schema is right and is published right; the encoding on the wire is wrong.
//
// This module makes the ENCODING of array/object arguments tolerant without
// touching what the schema means: every array- and object-typed node in a tool's
// Zod tree is wrapped in a preprocess step that JSON.parses a string that looks
// like JSON. Scalars are deliberately left strict — `confirm: "true"` and
// `page: "1"` are still errors, so the write-confirmation gate can never be
// tripped by a stringified boolean.
//
// The published JSON Schema must not change, and it doesn't. In zod v4 a
// preprocess is a ZodPipe whose `in` is a ZodTransform, and zod's JSON Schema
// emitter, in `io: "input"` mode, emits the pipe's `out` (the inner schema) when
// its `in` is a transform (`pipeProcessor` in zod/v4/core/json-schema-processors).
// The SDK's v4 conversion passes `io: opts.pipeStrategy ?? "input"` and never sets
// pipeStrategy for tool input schemas, so clients see the same `type: "array"`, the
// same items, the same descriptions and the same required list as before. That
// rests on a library default and on zod's special case, which is why it is asserted
// rather than trusted: `npm run verify:schemas` diffs coerced against un-coerced
// registration for every tool, so a change to either fails CI instead of shipping.

// Depth cap: a guard against a pathological/recursive schema, not a real limit —
// the deepest tool schema here is ~3 levels (param -> array -> object -> array).
const MAX_DEPTH = 6;

const parseJsonish = (value: unknown): unknown => {
  if (typeof value !== "string") return value;
  const trimmed = value.trim();
  if (!trimmed.startsWith("[") && !trimmed.startsWith("{")) return value;
  try {
    return JSON.parse(trimmed);
  } catch {
    // Not JSON after all. Hand the original string back so the client sees the
    // real type error ("expected array, received string") rather than a
    // confusing complaint about JSON syntax.
    return value;
  }
};

// Rebuilding a Zod node means cloning it with the same def and one field
// swapped, which keeps everything else the def carries (array min/max checks,
// object catchall/unknown-key policy). In v4 a `.describe()` lives in the global
// registry keyed by instance, not on the def, so the clone is made with
// `parent: true`: the registry walks `_zod.parent` and the clone inherits the
// original's description. Zod's public API has no "replace my inner type"
// operation, hence the def access.
type AnyDef = z.core.$ZodTypeDef & Record<string, unknown>;

const rebuild = (schema: z.ZodType, patch: Record<string, unknown>): z.ZodType =>
  schema.clone({ ...(schema.def as AnyDef), ...patch } as z.core.$ZodTypeDef, {
    parent: true,
  });

const coerceJsonish = (schema: z.ZodType, depth = 0): z.ZodType => {
  if (depth >= MAX_DEPTH) return schema;
  const def = schema.def as AnyDef;

  switch (def.type) {
    case "array": {
      const element = coerceJsonish(
        (schema as z.ZodArray<z.ZodType>).element,
        depth + 1,
      );
      return z.preprocess(parseJsonish, rebuild(schema, { element }));
    }

    case "object": {
      const shape = (schema as z.ZodObject).shape;
      const coercedShape: Record<string, z.ZodType> = Object.fromEntries(
        Object.entries(shape).map(([key, value]) => [
          key,
          coerceJsonish(value as z.ZodType, depth + 1),
        ]),
      );
      return z.preprocess(parseJsonish, rebuild(schema, { shape: coercedShape }));
    }

    // Wrappers: recurse into the inner type and put the wrapper back, so an
    // optional array still reports as optional to the schema converter.
    case "optional":
    case "nullable":
    case "default": {
      const inner = (def as unknown as { innerType: z.ZodType }).innerType;
      const coerced = coerceJsonish(inner, depth + 1);
      return coerced === inner ? schema : rebuild(schema, { innerType: coerced });
    }

    // Everything else — strings, numbers, booleans, enums, literals, unions,
    // records, tuples, schemas that already carry an effect — is left exactly
    // as declared.
    default:
      return schema;
  }
};

/**
 * Returns the tool's raw Zod shape with every array/object node made tolerant of
 * a JSON-string encoding. The published JSON Schema is unchanged.
 *
 * The walk reads zod-v4 internals (`def.type`). Every schema in this codebase is
 * built with the zod v4 API; a value without a v4 def would fall through the
 * `default` case untouched rather than break, so a mismatch loses the tolerance
 * before it loses correctness.
 */
export function coerceJsonishShape(shape: ZodRawShapeCompat): ZodRawShapeCompat {
  return Object.fromEntries(
    Object.entries(shape).map(([key, value]) => [
      key,
      coerceJsonish(value as unknown as z.ZodType),
    ]),
  ) as ZodRawShapeCompat;
}
