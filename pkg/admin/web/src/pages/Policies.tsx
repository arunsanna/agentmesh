import { FileText } from "lucide-react";
import { api } from "../lib/api";
import { useLoad } from "../lib/useLoad";
import { ErrorAlert } from "../components/ui/alert";
import { Card } from "../components/ui/card";

export function Policies() {
  const { data, error, loading } = useLoad(() => api.policyFiles(), "policies");
  return (
    <div className="max-w-3xl space-y-5">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Policy files</h1>
        <p className="text-sm text-muted-foreground">The Rego files the proxy has loaded. This list is read only.</p>
      </div>
      <ErrorAlert message={error} />
      {loading && !data && <p className="text-sm text-muted-foreground">Loading…</p>}
      {data && data.files.length === 0 && <p className="text-sm text-muted-foreground">No policy files are loaded.</p>}
      {data && data.files.length > 0 && (
        <Card>
          <ul className="divide-y">
            {data.files.map((f) => (
              <li key={f} className="flex items-center gap-3 px-4 py-3">
                <FileText className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                <span className="break-all font-mono text-sm">{f}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </div>
  );
}
