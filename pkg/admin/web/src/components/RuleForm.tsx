import { useState, type FormEvent, type ReactNode } from "react";
import { Save } from "lucide-react";
import type { Rule } from "../lib/api";
import { bothLists, buildRule, formFromRule, type RuleForm as FormState } from "../lib/rule";
import { Field } from "./Field";
import { ToolPicker } from "./ToolPicker";
import { Button } from "./ui/button";
import { Input } from "./ui/input";

type Props = {
  initial?: Rule;
  suggestions: string[];
  submitLabel: string;
  busy?: boolean;
  onSubmit: (rule: Rule) => void;
  extra?: ReactNode;
};

// The shared rule editor: tool pickers for allowed and blocked tools, the
// two limits and the two flags. Used for agents and for the default rule.
export function RuleForm({ initial, suggestions, submitLabel, busy, onSubmit, extra }: Props) {
  const [f, setF] = useState<FormState>(() => formFromRule(initial));
  const [errors, setErrors] = useState<{ maxTradeValue?: string; maxRecipients?: string }>({});
  const both = bothLists(f.allowed, f.blocked);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const r = buildRule(f);
    if (!r.ok) {
      setErrors(r.errors);
      return;
    }
    setErrors({});
    onSubmit(r.rule);
  };

  return (
    <form onSubmit={submit} className="space-y-5" noValidate>
      {extra}
      <ToolPicker
        id="allowed-tools"
        label="Allowed tools"
        tone="allow"
        help="Only these tools may be called. Leave empty for no allowlist: any tool that is not blocked is allowed."
        value={f.allowed}
        onChange={(allowed) => setF({ ...f, allowed })}
        suggestions={suggestions}
      />
      <ToolPicker
        id="blocked-tools"
        label="Blocked tools"
        tone="block"
        help="These tools are refused for this agent."
        value={f.blocked}
        onChange={(blocked) => setF({ ...f, blocked })}
        suggestions={suggestions}
      />
      {both.length > 0 && (
        <p role="status" className="rounded-md border bg-muted p-3 text-sm">
          In both lists: <span className="font-mono">{both.join(", ")}</span>. Check that this is what you want.
        </p>
      )}
      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="max-trade" label="Max trade value" help="Empty means no limit." error={errors.maxTradeValue}>
          <Input id="max-trade" inputMode="decimal" value={f.maxTradeValue} onChange={(e) => setF({ ...f, maxTradeValue: e.target.value })} aria-invalid={!!errors.maxTradeValue} aria-describedby="max-trade-help max-trade-error" />
        </Field>
        <Field id="max-recipients" label="Max recipients" help="Empty means no limit." error={errors.maxRecipients}>
          <Input id="max-recipients" inputMode="decimal" value={f.maxRecipients} onChange={(e) => setF({ ...f, maxRecipients: e.target.value })} aria-invalid={!!errors.maxRecipients} aria-describedby="max-recipients-help max-recipients-error" />
        </Field>
      </div>
      <div className="flex flex-wrap gap-x-8 gap-y-3">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" className="h-4 w-4 accent-[hsl(var(--primary))]" checked={f.readOnly} onChange={(e) => setF({ ...f, readOnly: e.target.checked })} />
          Read only
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" className="h-4 w-4 accent-[hsl(var(--primary))]" checked={f.testMode} onChange={(e) => setF({ ...f, testMode: e.target.checked })} />
          Test mode
        </label>
      </div>
      <Button type="submit" disabled={busy}>
        <Save className="h-4 w-4" aria-hidden="true" />
        {submitLabel}
      </Button>
    </form>
  );
}
