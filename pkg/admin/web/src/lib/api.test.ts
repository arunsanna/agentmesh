import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, request, setUnauthorizedHandler, tokenStore } from "./api";

const store = new Map<string, string>();

beforeEach(() => {
  store.clear();
  vi.stubGlobal("sessionStorage", {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => void store.set(k, v),
    removeItem: (k: string) => void store.delete(k),
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  setUnauthorizedHandler(null);
});

const reply = (status: number, body?: unknown) =>
  Promise.resolve(new Response(body === undefined ? null : JSON.stringify(body), { status }));

describe("request", () => {
  it("sends the token as a bearer header", async () => {
    tokenStore.set("REPLACE_ME");
    const doFetch = vi.fn(() => reply(200, { ok: 1 }));
    await request("GET", "/api/info", undefined, doFetch);
    const init = (doFetch.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer REPLACE_ME");
  });
  it("returns undefined for 204", async () => {
    expect(await request("DELETE", "/api/agents?id=x", undefined, () => reply(204))).toBeUndefined();
  });
  it("shows the server error text and status", async () => {
    const p = request("POST", "/api/agents", {}, () => reply(400, { error: "bad id" }));
    await expect(p).rejects.toMatchObject({ status: 400, message: "bad id (HTTP 400)" });
  });
  it("calls the unauthorized handler on 401", async () => {
    const h = vi.fn();
    setUnauthorizedHandler(h);
    await expect(request("GET", "/api/info", undefined, () => reply(401, {}))).rejects.toBeInstanceOf(ApiError);
    expect(h).toHaveBeenCalledOnce();
  });
  it("reports a network failure", async () => {
    const p = request("GET", "/api/info", undefined, () => Promise.reject(new Error("x")));
    await expect(p).rejects.toMatchObject({ status: 0 });
  });
});

describe("tokenStore", () => {
  it("keeps the token in sessionStorage only", () => {
    tokenStore.set("REPLACE_ME");
    expect(store.get("agentmesh_admin_token")).toBe("REPLACE_ME");
    tokenStore.clear();
    expect(tokenStore.get()).toBeNull();
  });
});
