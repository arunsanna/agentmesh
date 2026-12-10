export type Rule = {
  allowed_tools: string[];
  blocked_tools: string[];
  max_trade_value?: number;
  max_recipients?: number;
  read_only?: boolean;
  test_mode?: boolean;
};
export type Agent = Rule & { id: string };
export type AgentList = { trusted_domain: string; agents: Agent[] };
export type Verdict = { allow: boolean; reason: string };
export type Info = { version: string; evaluate: boolean };

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

const TOKEN_KEY = "agentmesh_admin_token";

// The token lives in sessionStorage only: it is gone when the tab closes.
export const tokenStore = {
  get: (): string | null => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string): void => sessionStorage.setItem(TOKEN_KEY, t),
  clear: (): void => sessionStorage.removeItem(TOKEN_KEY),
};

let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: (() => void) | null): void {
  onUnauthorized = fn;
}

type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  doFetch: FetchLike = (i, o) => fetch(i, o),
): Promise<T> {
  const headers: Record<string, string> = { Authorization: "Bearer " + (tokenStore.get() ?? "") };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res: Response;
  try {
    res = await doFetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "Cannot reach the admin API. Check that the proxy is running.");
  }
  if (res.status === 401) {
    onUnauthorized?.();
    throw new ApiError(401, "The token was refused. Log in again.");
  }
  if (!res.ok) {
    let msg = res.statusText || "Request failed";
    try {
      const j = (await res.json()) as { error?: unknown };
      if (typeof j.error === "string" && j.error !== "") msg = j.error;
    } catch {
      /* keep the status text */
    }
    throw new ApiError(res.status, msg + " (HTTP " + res.status + ")");
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const enc = encodeURIComponent;

export const api = {
  info: () => request<Info>("GET", "/api/info"),
  agents: () => request<AgentList>("GET", "/api/agents"),
  createAgent: (id: string, rule: Rule) => request<Agent>("POST", "/api/agents", { id, ...rule }),
  updateAgent: (id: string, rule: Rule) => request<Agent>("PUT", "/api/agents?id=" + enc(id), rule),
  deleteAgent: (id: string) => request<void>("DELETE", "/api/agents?id=" + enc(id)),
  defaultPolicy: () => request<Rule>("GET", "/api/default-policy"),
  setDefaultPolicy: (rule: Rule) => request<Rule>("PUT", "/api/default-policy", rule),
  policyFiles: () => request<{ files: string[] }>("GET", "/api/policy-files"),
  evaluate: (agentId: string, tool: string, args: Record<string, unknown>) =>
    request<Verdict>("POST", "/api/evaluate", { agent_id: agentId, tool, arguments: args }),
};

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : "Something went wrong";
}
