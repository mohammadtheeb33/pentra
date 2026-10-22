"use client";

import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { api, queryString } from "@/lib/api";
import type { Page } from "@/types/operator";

export function usePage<T>(resource: string, filters: Record<string, string | number | boolean | undefined | null> = {}) {
  const [page, setPage] = useState(1);
  const search = queryString({ ...filters, page, size: 50 });
  const result = useQuery({
    queryKey: [resource, search],
    queryFn: ({ signal }) => api<Page<T>>(`/${resource}?${search}`, { signal }),
  });
  const updatePage = (next: number) => setPage(next);
  const resetPage = () => setPage(1);
  return { ...result, page, updatePage, resetPage };
}
