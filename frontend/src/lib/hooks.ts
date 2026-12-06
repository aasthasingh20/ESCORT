"use client";

import { useCallback, useEffect, useState } from "react";
import { api, ApiError } from "@/lib/api";

interface Result<T> {
  path: string;
  tick: number;
  data?: T;
  error?: ApiError;
}

/** GET `path` (null = idle). Keeps previous data visible while reloading the same path. */
export function useApi<T>(path: string | null) {
  const [tick, setTick] = useState(0);
  const [res, setRes] = useState<Result<T>>();

  useEffect(() => {
    if (!path) return;
    let cancelled = false;
    api<T>(path)
      .then((data) => !cancelled && setRes({ path, tick, data }))
      .catch((e: unknown) => {
        const error = e instanceof ApiError ? e : new ApiError(0, "unknown", String(e));
        if (!cancelled) setRes({ path, tick, error });
      });
    return () => {
      cancelled = true;
    };
  }, [path, tick]);

  const reload = useCallback(() => setTick((t) => t + 1), []);
  const samePath = res?.path === path;
  const settled = samePath && res?.tick === tick;
  return {
    data: samePath ? res?.data : undefined,
    error: settled ? res?.error : undefined,
    loading: path !== null && !settled,
    reload,
  };
}

export function useDebounced<T>(value: T, ms = 300): T {
  const [debounced, setDebounced] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return debounced;
}
