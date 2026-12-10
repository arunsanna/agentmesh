import { useState, type FormEvent } from "react";
import { Ban, Check, Play } from "lucide-react";
import { api, errorMessage, type Verdict } from "../lib/api";
import { parseArguments, suggestTools } from "../lib/rule";
import { useLoad } from "../lib/useLoad";
import { Field } from "../components/Field";
import { ErrorAlert } from "../components/ui/alert";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card";
import { Input, Textarea } from "../components/ui/input";
import { cn } from "../lib/utils";

type Result = { verdict: Verdict; agent: string; tool: string };

// A dry run: the proxy evaluates the policy for this call and returns the
// verdict. Nothing is forwarded to a tool server and nothing is changed.
export function TryCall({ initialAgent }: { initialAgent?: string }) {
  const { data } = useLoad(async () => ({ list: await api.agents(), def: await api.defaultPolicy() }), "try");
  const [agent, setAgent] = useState(initialAgent ?? "");
  const [tool, setTool] = useState("");
  const [args, setArgs] = useState("{}");
  const [argsError, setArgsError] = useState<string>();
  const [error, setError] = useState<string>();
  const [result, setResult] = useState<Result>();
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(undefined);
    setResult(undefined);
    const parsed = parseArguments(args);
    if (!parsed.ok) {
      setArgsError(parsed.error);
      return;
    }
    setArgsError(undefined);
    setBusy(true);
    try {
      const a = agent.trim();
      const t = tool.trim();
      setResult({ verdict: await api.evaluate(a, t, parsed.value), agent: a, tool: t });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  const ids = data?.list.agents.map((a) => a.id) ?? [];
  const tools = suggestTools(data?.list.agents ?? [], data?.def);
  const allowed = result?.verdict.allow === true;

  return (
    <div className="max-w-3xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Try a tool call</h1>
        <p className="text-sm text-muted-foreground">See the verdict for a tool call from an agent. Nothing is sent to a tool server and nothing is changed.</p>
      </div>
      <Card>
        <CardContent className="pt-5">
          <form onSubmit={submit} className="space-y-4" noValidate>
            <Field id="try-agent" label="Agent SPIFFE ID" help="Pick a registered agent or type any SPIFFE ID, for example one outside the trusted domain.">
              <Input id="try-agent" list="try-agents" value={agent} onChange={(e) => setAgent(e.target.value)} autoComplete="off" spellCheck={false} aria-describedby="try-agent-help" />
              <datalist id="try-agents">
                {ids.map((i) => (
                  <option key={i} value={i} />
                ))}
              </datalist>
            </Field>
            <Field id="try-tool" label="Tool name">
              <Input id="try-tool" list="try-tools" value={tool} onChange={(e) => setTool(e.target.value)} autoComplete="off" spellCheck={false} />
              <datalist id="try-tools">
                {tools.map((t) => (
                  <option key={t} value={t} />
                ))}
              </datalist>
            </Field>
            <Field id="try-args" label="Arguments (JSON object)" error={argsError}>
              <Textarea id="try-args" value={args} onChange={(e) => setArgs(e.target.value)} spellCheck={false} aria-invalid={!!argsError} aria-describedby="try-args-error" />
            </Field>
            <Button type="submit" disabled={busy || agent.trim() === "" || tool.trim() === ""}>
              <Play className="h-4 w-4" aria-hidden="true" />
              {busy ? "Evaluating…" : "Evaluate"}
            </Button>
          </form>
        </CardContent>
      </Card>
      <ErrorAlert message={error} />
      {result && (
        <Card aria-live="polite" className={cn("border-2", allowed ? "border-allow-foreground/50" : "border-block-foreground/50")}>
          <CardHeader className="flex-row items-center gap-3 space-y-0">
            <span className={cn("flex h-9 w-9 items-center justify-center rounded-full", allowed ? "bg-allow text-allow-foreground" : "bg-block text-block-foreground")}>
              {allowed ? <Check className="h-5 w-5" aria-hidden="true" /> : <Ban className="h-5 w-5" aria-hidden="true" />}
            </span>
            <CardTitle className="text-xl">{allowed ? "Allowed" : "Denied"}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <p>
              <span className="text-muted-foreground">Reason: </span>
              <span className="break-words">{result.verdict.reason || "(no reason given)"}</span>
            </p>
            <p className="break-all">
              <span className="text-muted-foreground">Call: </span>
              <span className="font-mono">{result.tool}</span> <span className="text-muted-foreground">as</span> <span className="font-mono">{result.agent}</span>
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
