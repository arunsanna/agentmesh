import { useEffect, useRef, useState } from "react";
import { errorMessage } from "./api";

type State<T> = { data?: T; error?: string; loading: boolean };

// Load data when the key changes or reload() is called. Errors become text.
export function useLoad<T>(fn: () => Promise<T>, key: string) {
  const [state, setState] = useState<State<T>>({ loading: true });
  const [n, setN] = useState(0);
  const fnRef = useRef(fn);
  useEffect(() => {
    fnRef.current = fn;
  });
  useEffect(() => {
    let live = true;
    setState((s) => ({ data: s.data, loading: true }));
    fnRef.current().then(
      (data) => live && setState({ data, loading: false }),
      (e: unknown) => live && setState({ error: errorMessage(e), loading: false }),
    );
    return () => {
      live = false;
    };
  }, [key, n]);
  return { ...state, reload: () => setN((x) => x + 1) };
}
