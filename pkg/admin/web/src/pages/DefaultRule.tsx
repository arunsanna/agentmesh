import { useState } from "react";
import { api, errorMessage } from "../lib/api";
import { suggestTools } from "../lib/rule";
import { useLoad } from "../lib/useLoad";
import { RuleForm } from "../components/RuleForm";
import { ErrorAlert, Notice } from "../components/ui/alert";
import { Card, CardContent } from "../components/ui/card";

export function DefaultRule() {
  const { data, error: loadError, loading } = useLoad(async () => ({ def: await api.defaultPolicy(), list: await api.agents() }), "default");
  const [error, setError] = useState<string>();
  const [saved, setSaved] = useState<string>();
  const [busy, setBusy] = useState(false);

  return (
    <div className="max-w-3xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Default rule</h1>
        <p className="text-sm text-muted-foreground">Applies to any agent that is not registered.</p>
      </div>
      <ErrorAlert message={loadError} />
      {loading && !data && <p className="text-sm text-muted-foreground">Loading…</p>}
      {data && (
        <Card>
          <CardContent className="space-y-4 pt-5">
            <Notice message={saved} />
            <ErrorAlert message={error} />
            <RuleForm
              initial={data.def}
              suggestions={suggestTools(data.list.agents, data.def)}
              submitLabel="Save default rule"
              busy={busy}
              onSubmit={async (rule) => {
                setBusy(true);
                setError(undefined);
                setSaved(undefined);
                try {
                  await api.setDefaultPolicy(rule);
                  setSaved("Saved. The new default applies to the next request.");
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
    </div>
  );
}
