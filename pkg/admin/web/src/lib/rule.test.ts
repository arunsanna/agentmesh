import { describe, expect, it } from "vitest";
import type { Agent } from "./api";
import { addTool, bothLists, buildRule, formFromRule, parseArguments, parseLimit, removeTool, suggestTools } from "./rule";

const agent = (id: string, allowed: string[], blocked: string[]): Agent => ({ id, allowed_tools: allowed, blocked_tools: blocked });

describe("tool lists", () => {
  it("trims, ignores empty and duplicate names", () => {
    expect(addTool(["a"], "  b ")).toEqual(["a", "b"]);
    expect(addTool(["a"], "a")).toEqual(["a"]);
    expect(addTool(["a"], "   ")).toEqual(["a"]);
  });
  it("removes a name", () => {
    expect(removeTool(["a", "b"], "a")).toEqual(["b"]);
  });
  it("suggests each used tool once, sorted", () => {
    const got = suggestTools([agent("x", ["b", "a"], ["c"]), agent("y", ["a"], [])], { allowed_tools: [], blocked_tools: ["d", "c"] });
    expect(got).toEqual(["a", "b", "c", "d"]);
  });
  it("finds tools in both lists", () => {
    expect(bothLists(["a", "b"], ["b", "c"])).toEqual(["b"]);
  });
});

describe("limits", () => {
  it("treats empty as no limit", () => {
    expect(parseLimit(" ")).toEqual({ ok: true, value: undefined });
  });
  it("accepts zero and decimals", () => {
    expect(parseLimit("0")).toEqual({ ok: true, value: 0 });
    expect(parseLimit("2.5")).toEqual({ ok: true, value: 2.5 });
  });
  it("rejects negative and non-numbers", () => {
    expect(parseLimit("-1").ok).toBe(false);
    expect(parseLimit("abc").ok).toBe(false);
    expect(parseLimit("Infinity").ok).toBe(false);
  });
});

describe("buildRule", () => {
  it("round-trips a rule through the form", () => {
    const rule = { allowed_tools: ["a"], blocked_tools: ["b"], max_trade_value: 5, read_only: true };
    const built = buildRule(formFromRule(rule));
    expect(built).toEqual({ ok: true, rule });
  });
  it("omits unset limits and flags", () => {
    const built = buildRule(formFromRule());
    expect(built).toEqual({ ok: true, rule: { allowed_tools: [], blocked_tools: [] } });
  });
  it("reports field errors", () => {
    const built = buildRule({ ...formFromRule(), maxRecipients: "x" });
    expect(built.ok).toBe(false);
    if (!built.ok) expect(built.errors.maxRecipients).toBeTruthy();
  });
});

describe("parseArguments", () => {
  it("defaults to an empty object", () => {
    expect(parseArguments("")).toEqual({ ok: true, value: {} });
  });
  it("accepts an object and rejects other JSON", () => {
    expect(parseArguments('{"a":1}')).toEqual({ ok: true, value: { a: 1 } });
    expect(parseArguments("[1]").ok).toBe(false);
    expect(parseArguments("null").ok).toBe(false);
    expect(parseArguments("{").ok).toBe(false);
  });
});
