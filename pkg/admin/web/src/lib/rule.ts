import type { Agent, Rule } from "./api";

// Add a tool name to a list: trimmed, non-empty, no duplicates.
export function addTool(list: string[], raw: string): string[] {
  const name = raw.trim();
  if (name === "" || list.includes(name)) return list;
  return [...list, name];
}

export function removeTool(list: string[], name: string): string[] {
  return list.filter((t) => t !== name);
}

// Tools already used anywhere in the registry, for the picker suggestions.
export function suggestTools(agents: Agent[], def?: Rule): string[] {
  const all = new Set<string>();
  for (const r of [...agents, ...(def ? [def] : [])]) {
    for (const t of [...r.allowed_tools, ...r.blocked_tools]) all.add(t);
  }
  return [...all].sort((a, b) => a.localeCompare(b));
}

export function bothLists(allowed: string[], blocked: string[]): string[] {
  return allowed.filter((t) => blocked.includes(t));
}

export type LimitResult = { ok: true; value: number | undefined } | { ok: false; error: string };

// An empty field means no limit. Anything else must be a non-negative number.
export function parseLimit(text: string): LimitResult {
  const s = text.trim();
  if (s === "") return { ok: true, value: undefined };
  const n = Number(s);
  if (!Number.isFinite(n) || n < 0) return { ok: false, error: "Enter a number that is zero or more, or leave it empty for no limit." };
  return { ok: true, value: n };
}

export type RuleForm = {
  allowed: string[];
  blocked: string[];
  maxTradeValue: string;
  maxRecipients: string;
  readOnly: boolean;
  testMode: boolean;
};

export function formFromRule(r?: Rule): RuleForm {
  return {
    allowed: r?.allowed_tools ?? [],
    blocked: r?.blocked_tools ?? [],
    maxTradeValue: r?.max_trade_value === undefined ? "" : String(r.max_trade_value),
    maxRecipients: r?.max_recipients === undefined ? "" : String(r.max_recipients),
    readOnly: r?.read_only ?? false,
    testMode: r?.test_mode ?? false,
  };
}

export type BuildResult =
  | { ok: true; rule: Rule }
  | { ok: false; errors: { maxTradeValue?: string; maxRecipients?: string } };

export function buildRule(f: RuleForm): BuildResult {
  const trade = parseLimit(f.maxTradeValue);
  const rec = parseLimit(f.maxRecipients);
  if (!trade.ok || !rec.ok) {
    return {
      ok: false,
      errors: {
        maxTradeValue: trade.ok ? undefined : trade.error,
        maxRecipients: rec.ok ? undefined : rec.error,
      },
    };
  }
  const rule: Rule = { allowed_tools: f.allowed, blocked_tools: f.blocked };
  if (trade.value !== undefined) rule.max_trade_value = trade.value;
  if (rec.value !== undefined) rule.max_recipients = rec.value;
  if (f.readOnly) rule.read_only = true;
  if (f.testMode) rule.test_mode = true;
  return { ok: true, rule };
}

// A short plain-language summary of a rule, for the overview and the list.
export function briefRule(r: Rule): string {
  const parts: string[] = [];
  parts.push(r.allowed_tools.length === 0 ? "no allowlist" : r.allowed_tools.length + " allowed");
  parts.push(r.blocked_tools.length + " blocked");
  return parts.join(", ");
}

export type ArgsResult = { ok: true; value: Record<string, unknown> } | { ok: false; error: string };

export function parseArguments(text: string): ArgsResult {
  const s = text.trim();
  if (s === "") return { ok: true, value: {} };
  try {
    const v: unknown = JSON.parse(s);
    if (typeof v !== "object" || v === null || Array.isArray(v)) {
      return { ok: false, error: "Arguments must be a JSON object, for example {\"symbol\": \"ACME\"}." };
    }
    return { ok: true, value: v as Record<string, unknown> };
  } catch {
    return { ok: false, error: "Arguments are not valid JSON." };
  }
}
