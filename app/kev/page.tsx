'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowUpRight, Loader2, Search } from 'lucide-react';
import type { KevEntry } from '@/lib/types/vulnerability';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
  Select,
} from '@/components/ui/primitives';
import { formatDate } from '@/lib/utils';

interface KevCatalogResponse {
  catalogVersion: string;
  dateReleased: string;
  totalCount: number;
  filteredCount: number;
  entries: KevEntry[];
}

export default function KevDatabasePage() {
  const [search, setSearch] = useState('');
  const [ransomware, setRansomware] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<KevCatalogResponse | null>(null);

  const loadKev = async (q: string, rw: string) => {
    setLoading(true);
    setError(null);
    try {
      const sp = new URLSearchParams({ limit: '50' });
      if (q.trim()) sp.set('q', q.trim());
      if (rw) sp.set('ransomware', rw);
      const res = await fetch(`/api/kev?${sp.toString()}`);
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      setData(json as KevCatalogResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load CISA KEV catalog.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadKev('', '');
  }, []);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-2">
        <div>
          <h1 className="text-3xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
            CISA Active Exploits (KEV)
          </h1>
          <p className="text-base text-[var(--text-muted)] mt-1">
            Official CISA catalog of vulnerabilities confirmed to be actively attacked in the wild.
          </p>
        </div>
        {data && (
          <div className="text-xs text-[var(--text-muted)]">
            Version {data.catalogVersion} · Released {formatDate(data.dateReleased)} · {data.totalCount} total
          </div>
        )}
      </div>

      <Card>
        <CardContent className="p-5">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              loadKev(search, ransomware);
            }}
            className="flex flex-col sm:flex-row gap-3"
          >
            <div className="relative flex-1">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--text-muted)]" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by vulnerability name, vendor, product, or CVE..."
                className="pl-10"
              />
            </div>
            <Select
              value={ransomware}
              onChange={(e) => {
                setRansomware(e.target.value);
                loadKev(search, e.target.value);
              }}
              className="sm:w-56"
            >
              <option value="">All ransomware statuses</option>
              <option value="known">Known ransomware use</option>
            </Select>
            <Button type="submit" disabled={loading}>
              Filter
            </Button>
          </form>
        </CardContent>
      </Card>

      {error && (
        <Card className="border-rose-500/40 bg-rose-500/10">
          <CardContent className="p-4 text-sm text-rose-600 dark:text-rose-200">{error}</CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <CardTitle>
            Confirmed Exploited Vulnerabilities {data ? `(${data.filteredCount} matching)` : ''}
          </CardTitle>
          <CardDescription>
            Listed by vulnerability name first, with CVE ID underneath.
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          {loading ? (
            <div className="p-12 flex items-center justify-center gap-2 text-sm text-[var(--text-muted)]">
              <Loader2 className="h-5 w-5 animate-spin text-[var(--text-primary)]" />
              Loading CISA KEV catalog...
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-y border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-xs uppercase tracking-wider text-[var(--text-muted)]">
                  <tr>
                    <th className="py-3.5 px-6">Vulnerability Name &amp; ID</th>
                    <th className="py-3.5 px-4">Vendor / Product</th>
                    <th className="py-3.5 px-4">Added</th>
                    <th className="py-3.5 px-4">Fix Due Date</th>
                    <th className="py-3.5 px-6">Ransomware</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {(data?.entries ?? []).map((entry) => (
                    <tr key={entry.cveID} className="hover:bg-[var(--bg-hover)]">
                      <td className="py-4 px-6 align-top max-w-md">
                        <Link href={`/cve/${entry.cveID}`} className="group block space-y-1">
                          <div className="font-semibold text-[var(--text-primary)] group-hover:underline flex items-start gap-1">
                            <span>{entry.vulnerabilityName}</span>
                            <ArrowUpRight className="h-4 w-4 shrink-0 mt-0.5 opacity-50 group-hover:opacity-100" />
                          </div>
                          <div className="text-xs text-[var(--text-muted)] line-clamp-1">
                            {entry.requiredAction}
                          </div>
                          <span className="inline-block font-mono text-xs rounded border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-0.5 text-[var(--text-secondary)]">
                            {entry.cveID}
                          </span>
                        </Link>
                      </td>
                      <td className="py-4 px-4 align-top">
                        <div className="font-medium text-[var(--text-primary)]">{entry.vendorProject}</div>
                        <div className="text-xs text-[var(--text-muted)]">{entry.product}</div>
                      </td>
                      <td className="py-4 px-4 align-top text-[var(--text-muted)] whitespace-nowrap">
                        {entry.dateAdded}
                      </td>
                      <td className="py-4 px-4 align-top text-amber-600 dark:text-amber-300 font-medium whitespace-nowrap">
                        {entry.dueDate}
                      </td>
                      <td className="py-4 px-6 align-top">
                        {(entry.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known' ? (
                          <Badge className="bg-rose-600/15 text-rose-600 dark:text-rose-300 border-rose-500/40">
                            Known
                          </Badge>
                        ) : (
                          <span className="text-xs text-[var(--text-muted)]">Unknown</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
