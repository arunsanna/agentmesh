import { useState } from "react";
import { Pencil, PlayCircle, Plus, Search } from "lucide-react";
import { api } from "../lib/api";
import { briefRule } from "../lib/rule";
import { useLoad } from "../lib/useLoad";
import { ErrorAlert } from "../components/ui/alert";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card } from "../components/ui/card";
import { Input } from "../components/ui/input";
import type { Nav } from "../App";

export function Agents({ go }: { go: (n: Nav) => void }) {
  const { data, error, loading } = useLoad(() => api.agents(), "agents");
  const [q, setQ] = useState("");
  const needle = q.trim().toLowerCase();
  const rows = (data?.agents ?? []).filter((a) => a.id.toLowerCase().includes(needle));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">Agents</h1>
          <p className="text-sm text-muted-foreground">Every registered agent and its tool rules.</p>
        </div>
        <Button onClick={() => go({ name: "new" })}>
          <Plus className="h-4 w-4" aria-hidden="true" />
          Register agent
        </Button>
      </div>
      <div className="relative max-w-md">
        <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-muted-foreground" aria-hidden="true" />
        <Input aria-label="Search agents" placeholder="Search by SPIFFE ID" className="pl-9" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <ErrorAlert message={error} />
      {loading && !data && <p className="text-sm text-muted-foreground">Loading…</p>}
      {data && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">{data.agents.length === 0 ? "No agents are registered yet." : "No agent matches that search."}</p>
      )}
      <ul className="space-y-3">
        {rows.map((a) => (
          <li key={a.id}>
            <Card className="flex flex-col gap-3 p-4 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 space-y-2">
                <p className="break-all font-mono text-sm font-medium">{a.id}</p>
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="allow">{a.allowed_tools.length === 0 ? "No allowlist" : a.allowed_tools.length + " allowed"}</Badge>
                  <Badge variant="block">{a.blocked_tools.length} blocked</Badge>
                  {a.read_only && <Badge variant="outline">read only</Badge>}
                  {a.test_mode && <Badge variant="outline">test mode</Badge>}
                  <span className="sr-only">{briefRule(a)}</span>
                </div>
              </div>
              <div className="flex shrink-0 gap-2">
                <Button variant="outline" size="sm" onClick={() => go({ name: "try", id: a.id })} aria-label={"Try a tool call as " + a.id}>
                  <PlayCircle className="h-4 w-4" aria-hidden="true" />
                  Try
                </Button>
                <Button variant="secondary" size="sm" onClick={() => go({ name: "edit", id: a.id })} aria-label={"Edit " + a.id}>
                  <Pencil className="h-4 w-4" aria-hidden="true" />
                  Edit
                </Button>
              </div>
            </Card>
          </li>
        ))}
      </ul>
    </div>
  );
}
