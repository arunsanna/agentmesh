import { useState, type FormEvent } from "react";
import { LogIn, ShieldCheck } from "lucide-react";
import { api, errorMessage, tokenStore } from "../lib/api";
import { Field } from "../components/Field";
import { ErrorAlert } from "../components/ui/alert";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../components/ui/card";
import { Input } from "../components/ui/input";

export function Login({ onLogin, notice }: { onLogin: () => void; notice?: string }) {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | undefined>(notice);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    tokenStore.set(token.trim());
    try {
      await api.info();
      setToken("");
      onLogin();
    } catch (err) {
      tokenStore.clear();
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center p-4">
      <Card className="w-full max-w-md">
        <CardHeader>
          <div className="mb-2 flex h-10 w-10 items-center justify-center rounded-md bg-primary text-primary-foreground">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <CardTitle className="text-xl">AgentMesh console</CardTitle>
          <CardDescription>Enter the admin token to manage agents and their tool rules. The token stays in this tab only.</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={submit} className="space-y-4">
            <Field id="token" label="Admin token">
              <Input id="token" type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" autoFocus required />
            </Field>
            <ErrorAlert message={error} />
            <Button type="submit" className="w-full" disabled={busy || token.trim() === ""}>
              <LogIn className="h-4 w-4" aria-hidden="true" />
              {busy ? "Checking…" : "Log in"}
            </Button>
          </form>
        </CardContent>
      </Card>
    </main>
  );
}
