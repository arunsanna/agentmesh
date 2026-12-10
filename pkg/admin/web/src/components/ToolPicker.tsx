import { useState } from "react";
import { Ban, Check, Plus, X } from "lucide-react";
import { addTool, removeTool } from "../lib/rule";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Input } from "./ui/input";
import { Label } from "./ui/label";
import { cn } from "../lib/utils";

type Props = {
  id: string;
  label: string;
  help: string;
  tone: "allow" | "block";
  value: string[];
  onChange: (next: string[]) => void;
  suggestions: string[];
};

// Chips for the tools in a list, with suggestions from tools already used in
// the registry and free entry (Enter or comma adds the typed name).
export function ToolPicker({ id, label, help, tone, value, onChange, suggestions }: Props) {
  const [text, setText] = useState("");
  const Icon = tone === "allow" ? Check : Ban;
  const shown = suggestions.filter((s) => !value.includes(s) && s.toLowerCase().includes(text.trim().toLowerCase())).slice(0, 12);

  const commit = (raw: string) => {
    onChange(addTool(value, raw));
    setText("");
  };

  return (
    <div className={cn("rounded-md border p-3", tone === "allow" ? "border-allow-foreground/30" : "border-block-foreground/30")}>
      <div className="flex items-center gap-2">
        <Icon className={cn("h-4 w-4", tone === "allow" ? "text-allow-foreground" : "text-block-foreground")} aria-hidden="true" />
        <Label htmlFor={id}>{label}</Label>
        <Badge variant={tone}>{value.length}</Badge>
      </div>
      <p id={id + "-help"} className="mt-1 text-xs text-muted-foreground">
        {help}
      </p>
      <ul className="mt-3 flex min-h-8 flex-wrap gap-2" aria-label={label + " list"}>
        {value.length === 0 && <li className="text-xs italic text-muted-foreground">None</li>}
        {value.map((t) => (
          <li key={t}>
            <Badge variant={tone} className="gap-1 py-1 pl-3 pr-1 text-sm">
              <span className="break-all font-mono text-xs">{t}</span>
              <button
                type="button"
                onClick={() => onChange(removeTool(value, t))}
                aria-label={"Remove " + t + " from " + label.toLowerCase()}
                className="rounded-full p-1 hover:bg-black/10 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring dark:hover:bg-white/10"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            </Badge>
          </li>
        ))}
      </ul>
      <div className="mt-3 flex gap-2">
        <Input
          id={id}
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === ",") {
              e.preventDefault();
              commit(text);
            }
          }}
          placeholder="Type a tool name, press Enter"
          aria-describedby={id + "-help"}
          autoComplete="off"
          spellCheck={false}
        />
        <Button variant="secondary" onClick={() => commit(text)} disabled={text.trim() === ""} aria-label={"Add to " + label.toLowerCase()}>
          <Plus className="h-4 w-4" aria-hidden="true" />
          Add
        </Button>
      </div>
      {shown.length > 0 && (
        <div className="mt-3">
          <p className="text-xs text-muted-foreground">Tools already used in the registry:</p>
          <ul className="mt-1.5 flex flex-wrap gap-1.5" aria-label={"Suggestions for " + label.toLowerCase()}>
            {shown.map((s) => (
              <li key={s}>
                <button
                  type="button"
                  onClick={() => commit(s)}
                  className="rounded-md border border-dashed px-2 py-1 font-mono text-xs hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  + {s}
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
