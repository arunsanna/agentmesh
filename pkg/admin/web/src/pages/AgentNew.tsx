import { useState } from "react";
import { api, errorMessage } from "../lib/api";
import { useLoad } from "../lib/useLoad";
import { suggestTools } from "../lib/rule";
import { Field } from "../components/Field";
import { RuleForm } from "../components/RuleForm";
import { ErrorAlert } from "../components/ui/alert";
import { Card, CardContent } from "../components/ui/card";
import { Input } from "../components/ui/input";
import type { Nav } from "../App";

export function AgentNew({ go }: { go: (n: Nav) => void }) {
  const { data } = useLoad(async () => ({ list: await api.agents(), def: await api.defaultPolicy() }), "new-agent");
  const [id, setId] = useState("");
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const domain = data?.list.trusted_domain;

  return (
    <div className="max-w-3xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Register an agent</h1>
        <p className="text-sm text-muted-foreground">Rules apply to the next request, with no restart.</p>
      </div>
      <Card>
        <CardContent className="pt-5">
          <RuleForm
            suggestions={suggestTools(data?.list.agents ?? [], data?.def)}
            submitLabel="Register agent"
            busy={busy}
            extra={
              <>
                <Field id="agent-id" label="SPIFFE ID" help={domain ? "Must start with " + domain : "For example spiffe://example.org/agent/name"}>
                  <Input id="agent-id" value={id} onChange={(e) => setId(e.target.value)} placeholder={(domain ?? "spiffe://example.org/") + "agent/name"} autoComplete="off" spellCheck={false} aria-describedby="agent-id-help" />
                </Field>
                <ErrorAlert message={error} />
              </>
            }
            onSubmit={async (rule) => {
              setBusy(true);
              setError(undefined);
              try {
                const made = await api.createAgent(id.trim(), rule);
                go({ name: "edit", id: made.id, notice: "Agent registered." });
              } catch (e) {
                setError(errorMessage(e));
              } finally {
                setBusy(false);
              }
            }}
          />
        </CardContent>
      </Card>
    </div>
  );
}
