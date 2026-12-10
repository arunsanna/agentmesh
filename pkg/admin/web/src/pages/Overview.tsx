import { FileText, Globe2, Server, Users } from "lucide-react";
import type { ReactNode } from "react";
import { api } from "../lib/api";
import { briefRule } from "../lib/rule";
import { useLoad } from "../lib/useLoad";
import { ErrorAlert } from "../components/ui/alert";
import { Badge } from "../components/ui/badge";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card";
import type { Nav } from "../App";

function Stat({ icon, label, children }: { icon: ReactNode; label: string; children: ReactNode }) {
  return (
    <Card>
      <CardHeader className="flex-row items-center gap-2 space-y-0 pb-1">
        <span className="text-muted-foreground">{icon}</span>
        <CardTitle className="text-sm font-medium text-muted-foreground">{label}</CardTitle>
      </CardHeader>
      <CardContent className="pt-1">{children}</CardContent>
    </Card>
  );
}

export function Overview({ go }: { go: (n: Nav) => void }) {
  const { data, error, loading } = useLoad(async () => {
    const [agents, def, files, info] = await Promise.all([api.agents(), api.defaultPolicy(), api.policyFiles(), api.info()]);
    return { agents, def, files, info };
  }, "overview");

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Overview</h1>
        <p className="text-sm text-muted-foreground">The registry and policy this proxy is enforcing right now.</p>
      </div>
      <ErrorAlert message={error} />
      {loading && !data && <p className="text-sm text-muted-foreground">Loading…</p>}
      {data && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Stat icon={<Users className="h-4 w-4" aria-hidden="true" />} label="Registered agents">
              <p className="text-3xl font-semibold">{data.agents.agents.length}</p>
            </Stat>
            <Stat icon={<Globe2 className="h-4 w-4" aria-hidden="true" />} label="Trusted domain">
              <p className="break-all font-mono text-sm">{data.agents.trusted_domain}</p>
            </Stat>
            <Stat icon={<FileText className="h-4 w-4" aria-hidden="true" />} label="Policy files loaded">
              <p className="text-3xl font-semibold">{data.files.files.length}</p>
            </Stat>
            <Stat icon={<Server className="h-4 w-4" aria-hidden="true" />} label="Proxy version">
              <p className="break-all font-mono text-lg">{data.info.version}</p>
            </Stat>
          </div>
          <Card>
            <CardHeader>
              <CardTitle>Default rule for unknown agents</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="text-sm">{briefRule(data.def)}</p>
              <div className="flex flex-wrap gap-2">
                {data.def.blocked_tools.slice(0, 6).map((t) => (
                  <Badge key={t} variant="block" className="font-mono">
                    {t}
                  </Badge>
                ))}
                {data.def.blocked_tools.length > 6 && <Badge variant="outline">+{data.def.blocked_tools.length - 6} more</Badge>}
              </div>
              <div className="flex flex-wrap gap-2 pt-1">
                <Button variant="outline" size="sm" onClick={() => go({ name: "default" })}>
                  Edit default rule
                </Button>
                <Button size="sm" onClick={() => go({ name: "try" })}>
                  Try a tool call
                </Button>
              </div>
            </CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
