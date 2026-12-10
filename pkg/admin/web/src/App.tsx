import { useEffect, useState } from "react";
import { FileText, LayoutDashboard, LogOut, Moon, PlayCircle, ShieldCheck, SlidersHorizontal, Sun, Users } from "lucide-react";
import { setUnauthorizedHandler, tokenStore } from "./lib/api";
import { applyTheme, initialTheme, type Theme } from "./lib/theme";
import { cn } from "./lib/utils";
import { Button } from "./components/ui/button";
import { AgentEdit } from "./pages/AgentEdit";
import { AgentNew } from "./pages/AgentNew";
import { Agents } from "./pages/Agents";
import { DefaultRule } from "./pages/DefaultRule";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { Policies } from "./pages/Policies";
import { TryCall } from "./pages/TryCall";

export type Nav =
  | { name: "overview" }
  | { name: "agents" }
  | { name: "new" }
  | { name: "edit"; id: string; notice?: string }
  | { name: "default" }
  | { name: "policies" }
  | { name: "try"; id?: string };

const items: { name: Nav["name"]; label: string; icon: typeof Users }[] = [
  { name: "overview", label: "Overview", icon: LayoutDashboard },
  { name: "agents", label: "Agents", icon: Users },
  { name: "default", label: "Default rule", icon: SlidersHorizontal },
  { name: "policies", label: "Policy files", icon: FileText },
  { name: "try", label: "Try a tool call", icon: PlayCircle },
];

export function App() {
  const [authed, setAuthed] = useState(() => !!tokenStore.get());
  const [lostSession, setLostSession] = useState(false);
  const [nav, setNav] = useState<Nav>({ name: "overview" });
  const [theme, setTheme] = useState<Theme>(initialTheme);

  useEffect(() => applyTheme(theme), [theme]);
  useEffect(() => {
    setUnauthorizedHandler(() => {
      tokenStore.clear();
      setLostSession(true);
      setAuthed(false);
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  const logout = () => {
    tokenStore.clear();
    setLostSession(false);
    setAuthed(false);
    setNav({ name: "overview" });
  };

  if (!authed) {
    return <Login notice={lostSession ? "The token was refused. Log in again." : undefined} onLogin={() => { setLostSession(false); setAuthed(true); }} />;
  }

  const active = nav.name === "new" || nav.name === "edit" ? "agents" : nav.name;

  return (
    <div className="min-h-screen lg:flex">
      <aside className="border-b bg-card lg:sticky lg:top-0 lg:h-screen lg:w-60 lg:shrink-0 lg:border-b-0 lg:border-r">
        <div className="flex items-center justify-between gap-2 px-4 py-3 lg:flex-col lg:items-stretch lg:gap-4 lg:py-5">
          <div className="flex items-center gap-2">
            <span className="flex h-8 w-8 items-center justify-center rounded-md bg-primary text-primary-foreground">
              <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="font-semibold">AgentMesh</span>
          </div>
          <div className="flex gap-1 lg:hidden">
            <ThemeButton theme={theme} setTheme={setTheme} />
            <Button variant="ghost" size="icon" onClick={logout} aria-label="Log out">
              <LogOut className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>
        </div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-3 pb-3 lg:flex-col lg:overflow-visible lg:pb-0">
          {items.map(({ name, label, icon: Icon }) => (
            <button
              key={name}
              type="button"
              onClick={() => setNav({ name } as Nav)}
              aria-current={active === name ? "page" : undefined}
              className={cn(
                "flex shrink-0 items-center gap-2 rounded-md px-3 py-2 text-sm font-medium focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
                active === name ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-accent hover:text-accent-foreground",
              )}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              {label}
            </button>
          ))}
        </nav>
        <div className="mt-auto hidden gap-1 p-3 lg:absolute lg:bottom-0 lg:flex lg:w-60">
          <ThemeButton theme={theme} setTheme={setTheme} />
          <Button variant="ghost" onClick={logout} className="flex-1 justify-start">
            <LogOut className="h-4 w-4" aria-hidden="true" />
            Log out
          </Button>
        </div>
      </aside>
      <main className="min-w-0 flex-1 p-4 sm:p-6 lg:p-8">
        {nav.name === "overview" && <Overview go={setNav} />}
        {nav.name === "agents" && <Agents go={setNav} />}
        {nav.name === "new" && <AgentNew go={setNav} />}
        {nav.name === "edit" && <AgentEdit key={nav.id} id={nav.id} notice={nav.notice} go={setNav} />}
        {nav.name === "default" && <DefaultRule />}
        {nav.name === "policies" && <Policies />}
        {nav.name === "try" && <TryCall key={nav.id ?? ""} initialAgent={nav.id} />}
      </main>
    </div>
  );
}

function ThemeButton({ theme, setTheme }: { theme: Theme; setTheme: (t: Theme) => void }) {
  const dark = theme === "dark";
  return (
    <Button variant="ghost" size="icon" onClick={() => setTheme(dark ? "light" : "dark")} aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}>
      {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
    </Button>
  );
}
