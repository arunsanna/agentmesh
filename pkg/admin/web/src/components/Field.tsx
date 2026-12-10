import type { ReactNode } from "react";
import { Label } from "./ui/label";

// A labelled form row with optional help and error text tied to the control.
export function Field({ id, label, help, error, children }: { id: string; label: string; help?: string; error?: string; children: ReactNode }) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id}>{label}</Label>
      {children}
      {help && (
        <p id={id + "-help"} className="text-xs text-muted-foreground">
          {help}
        </p>
      )}
      {error && (
        <p id={id + "-error"} role="alert" className="text-xs font-medium text-destructive">
          {error}
        </p>
      )}
    </div>
  );
}
