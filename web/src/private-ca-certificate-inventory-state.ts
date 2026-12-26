import { useRef, useState } from 'react';

export type CertificateMetadata = {
  id: string;
  tenant_id: string | null;
  organization_id: string | null;
  order_id: string;
  trust_domain_id: string;
  profile_id: string;
  serial_number: string;
  certificate_sha256: string;
  subject: string;
  status: string;
  not_before: string;
  not_after: string;
  created_at: string;
  updated_at: string;
};

type Cursor = { created_at: string; id: string };
type InventoryPage = { items: CertificateMetadata[]; next_cursor: Cursor | null };
type Filters = { status: string; domain: string; limit: string };
type Query = { filters: Filters; cursors: Array<Cursor | null> };
type ResponseBody = { success: boolean; data: InventoryPage };

const initialFilters: Filters = { status: '', domain: '', limit: '20' };
const initialQuery: Query = { filters: initialFilters, cursors: [null] };
const base = '/v1/admin/private-ca/certificates';

function queryPath({ filters, cursors }: Query): string {
  const query = new URLSearchParams({ limit: filters.limit });
  if (filters.status) query.set('status', filters.status);
  if (filters.domain.trim()) query.set('trust_domain_id', filters.domain.trim());
  const cursor = cursors[cursors.length - 1];
  if (cursor) {
    // Preserve the database timestamp precision when sending the cursor back.
    query.set('after_created_at', cursor.created_at);
    query.set('after_id', cursor.id);
  }
  return `${base}?${query}`;
}

/** Keep the last successful page while showing its details and while paging back. */
export function useCertificateInventory(token: string, onSessionExpired: () => void) {
  const [filters, setFilters] = useState(initialFilters);
  const [query, setQuery] = useState(initialQuery);
  const [page, setPage] = useState<InventoryPage | null>(null);
  const [detail, setDetail] = useState<CertificateMetadata | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [failed, setFailed] = useState<{ query: Query } | { id: string } | null>(null);
  const pending = useRef(false);

  async function read<T>(path: string): Promise<T | null> {
    if (pending.current) return null;
    pending.current = true;
    setBusy(true);
    setError('');
    setFailed(null);
    try {
      const response = await fetch(path, { headers: { Authorization: `Bearer ${token}` } });
      if (response.status === 401) {
        onSessionExpired();
        return null;
      }
      if (response.status === 403) {
        setPage(null);
        setDetail(null);
        setError('没有读取证书的权限。');
        return null;
      }
      if (!response.ok) {
        setError(response.status >= 500 ? '服务暂时无法处理请求，请稍后重试。' : `证书请求失败（HTTP ${response.status}）。`);
        return null;
      }
      return await response.json() as T;
    } catch {
      setError('连接服务失败，请检查连接后重试。');
      return null;
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  async function load(next: Query) {
    const result = await read<ResponseBody>(queryPath(next));
    if (result?.success && Array.isArray(result.data?.items)
      && (result.data.next_cursor === null || (result.data.next_cursor?.id && result.data.next_cursor.created_at))) {
      setPage(result.data);
      setQuery(next);
      return;
    }
    if (result) setError('证书库存响应无效，请重试。');
    setFailed({ query: next });
  }

  async function open(id: string) {
    const result = await read<CertificateMetadata>(`${base}/${encodeURIComponent(id)}`);
    if (result?.id === id) {
      setDetail(result);
      return;
    }
    if (result) setError('证书详情响应无效，请重试。');
    setFailed({ id });
  }

  function changeFilter(key: keyof Filters, value: string) {
    setFilters((current) => ({ ...current, [key]: value }));
  }

  function back() {
    setDetail(null);
    setError('');
    setFailed(null);
  }

  const dirty = filters.status !== query.filters.status || filters.domain.trim() !== query.filters.domain
    || filters.limit !== query.filters.limit;
  return {
    filters, changeFilter, page, detail, busy, error, failed, dirty,
    pageNumber: query.cursors.length,
    search: () => load({ filters: { ...filters, domain: filters.domain.trim() }, cursors: [null] }),
    previous: () => load({ ...query, cursors: query.cursors.slice(0, -1) }),
    next: () => page?.next_cursor && load({ ...query, cursors: [...query.cursors, page.next_cursor] }),
    open, back,
    retry: () => failed && ('query' in failed ? load(failed.query) : open(failed.id))
  };
}
