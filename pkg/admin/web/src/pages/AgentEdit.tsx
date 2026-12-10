import { useState } from "react";
import { PlayCircle, Trash2 } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { suggestTools } from "../lib/rule";
import { useLoad } from "../lib/useLoad";
import { RuleForm } from "../components/RuleForm";
import { ErrorAlert, Notice } from "../components/ui/alert";
import { Button } from "../components/ui/button";
import { Card, CardContent } from "../components/ui/card";
import { ConfirmDialog } from "../components/ui/confirm-dialog";
import type { Nav } from "../App";

export function AgentEdit({ id, notice, go }: { id: string; notice?: string; go: (n: Nav) => void }) {
  const { data, error: loadError, loading } = useLoad(async () => ({ agent: await api.agents().then((l) => l.agents), def: await api.defaultPolicy() }), "edit:" + id);
  const [error, setError] = useState<string>();
  const [saved, setSaved] = useState(notice);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const agent = data?.agent.find((a) => a.id === id);

  const remove = async () => {
    setBusy(true);
    try {
      await api.deleteAgent(id);
      go({ name: "agents" });
    } catch (e) {
      setConfirm(false);
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="text-2xl font-semibold tracking-tight">Edit agent</h1>
          <p className="break-all font-mono text-sm text-muted-foreground">{id}</p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => go({ name: "try", id })}>
            <PlayCircle className="h-4 w-4" aria-hidden="true" />
            Try a tool call
          </Button>
          <Button variant="outline" className="text-destructive" onClick={() => setConfirm(true)}>
            <Trash2 className="h-4 w-4" aria-hidden="true" />
            Delete
          </Button>
        </div>
      </div>
      <ErrorAlert message={loadError} />
      {loading && !data && <p className="text-sm text-muted-foreground">Loading…</p>}
      {data && !agent && !loadError && <ErrorAlert message="This agent is not in the registry." />}
      {data && agent && (
        <Card>
          <CardContent className="space-y-4 pt-5">
            <Notice message={saved} />
            <ErrorAlert message={error} />
            <RuleForm
              initial={agent}
              suggestions={suggestTools(data.agent, data.def)}
              submitLabel="Save changes"
              busy={busy}
              onSubmit={async (rule) => {
                setBusy(true);
                setError(undefined);
                setSaved(undefined);
                try {
                  await api.updateAgent(id, rule);
                  setSaved("Saved. The new rule applies to the next request.");
                } catch (e) {
                  setError(errorMessage(e));
                } finally {
                  setBusy(false);
                }
              }}
            />
          </CardContent>
        </Card>
      )}
      <ConfirmDialog
        open={confirm}
        title="Delete this agent?"
        description={id + " goes back to the default rule for unknown agents."}
        confirmLabel="Delete agent"
        busy={busy}
        onConfirm={remove}
        onCancel={() => setConfirm(false)}
      />
    </div>
  );
}
