import { AlertTriangle, CheckCircle2 } from "lucide-react";
import { cn } from "../../lib/utils";

// Messages are always rendered as text.
export function ErrorAlert({ message, className }: { message?: string; className?: string }) {
  if (!message) return null;
  return (
    <div role="alert" className={cn("flex items-start gap-2 rounded-md border border-destructive/50 bg-block p-3 text-sm text-block-foreground", className)}>
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <span className="break-words">{message}</span>
    </div>
  );
}

export function Notice({ message, className }: { message?: string; className?: string }) {
  if (!message) return null;
  return (
    <div role="status" className={cn("flex items-start gap-2 rounded-md border bg-allow p-3 text-sm text-allow-foreground", className)}>
      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
      <span className="break-words">{message}</span>
    </div>
  );
}
