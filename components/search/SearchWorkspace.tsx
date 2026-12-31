'use client';

import React, { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import {
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Download,
  Flame,
  Layers,
  Loader2,
  Printer,
  Radio,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  X,
  Zap,
} from 'lucide-react';
import type { ExposureContext, SearchQueryResult } from '@/lib/types/vulnerability';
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
import {
  EpssDistributionChart,
  SeverityDistributionChart,
} from '@/components/charts/RiskCharts';
import { exportSearchResultsToCsv, triggerPdfPrint } from '@/lib/client/export';
import { loadLastSearchResult, saveScanToHistory } from '@/lib/client/history';
import {
  formatDate,
  formatPercent,
  priorityActionLabel,
  priorityBadgeClass,
  severityBadgeClass,
} from '@/lib/utils';

const QUICK_PRESETS = [
  { label: 'Apache HTTP Server 2.4.49', query: 'Apache HTTP Server 2.4.49' },
  { label: 'Apache Tomcat 9.0.80', query: 'Apache Tomcat 9.0.80' },
  { label: 'Nginx 1.24.0', query: 'Nginx 1.24.0' },
  { label: 'OpenSSL 1.1.1k', query: 'OpenSSL 1.1.1k' },
  { label: 'SMTP', query: 'smtp' },
  { label: 'CVE-2021-41773', query: 'CVE-2021-41773' },
];

const PAGE_SIZE = 12;

function severityBarColor(sev?: string): string {
  switch ((sev ?? '').toUpperCase()) {
    case 'CRITICAL':
      return '#f43f5e';
    case 'HIGH':
      return '#f97316';
    case 'MEDIUM':
      return '#f59e0b';
    case 'LOW':
      return '#10b981';
    default:
      return '#71717a';
  }
}

export function SearchWorkspace({
  heading = 'Security Risk Dashboard',
  subheading = 'Search any software, version, or CVE ID to see plain-English security risks and what to fix first.',
}: {
  heading?: string;
  subheading?: string;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const initialQ = searchParams.get('q') ?? '';
  const initialExposure = (searchParams.get('exposure') as ExposureContext) ?? 'unknown';

  const [query, setQuery] = useState(initialQ);
  const [exposure, setExposure] = useState<ExposureContext>(
    ['internet-facing', 'internal', 'isolated', 'unknown'].includes(initialExposure)
      ? initialExposure
      : 'unknown'
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<SearchQueryResult | null>(null);

  // Clean collapsible filters
  const [showFilters, setShowFilters] = useState(false);
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [minEpssFilter, setMinEpssFilter] = useState('0');
  const [cweFilter, setCweFilter] = useState('');
  const [kevFilter, setKevFilter] = useState('ALL');
  const [matchFilter, setMatchFilter] = useState('ALL');
  const [publishedAfter, setPublishedAfter] = useState('');
  const [sortBy, setSortBy] = useState<'priority' | 'newest' | 'epss' | 'cvss'>('priority');
  const [page, setPage] = useState(1);

  const activeFilterCount = [
    severityFilter !== 'ALL',
    minEpssFilter !== '0',
    cweFilter.trim().length > 0,
    kevFilter !== 'ALL',
    matchFilter !== 'ALL',
    publishedAfter.length > 0,
  ].filter(Boolean).length;

  function clearFilters() {
    setSeverityFilter('ALL');
    setMinEpssFilter('0');
    setCweFilter('');
    setKevFilter('ALL');
    setMatchFilter('ALL');
    setPublishedAfter('');
    setPage(1);
  }

  async function runSearch(targetQuery: string, targetExposure: ExposureContext) {
    const trimmed = targetQuery.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);
    setPage(1);

    try {
      const sp = new URLSearchParams({ q: trimmed, exposure: targetExposure });
      const res = await fetch(`/api/search?${sp.toString()}`);
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Search failed with status ${res.status}`);
      }
      const typed = data as SearchQueryResult;
      setResult(typed);
      setSortBy(!typed.resolvedProduct && typed.mode === 'product' ? 'newest' : 'priority');
      saveScanToHistory(typed);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to reach backend search API.');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (initialQ) {
      setQuery(initialQ);
      runSearch(initialQ, exposure);
    } else {
      const last = loadLastSearchResult();
      if (last) {
        setResult(last);
        setQuery(last.query);
      }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialQ]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = query.trim();
    if (!trimmed) return;
    const basePath = pathname === '/' ? '/' : '/search';
    router.replace(`${basePath}?q=${encodeURIComponent(trimmed)}&exposure=${exposure}`);
    runSearch(trimmed, exposure);
  };

  const handlePresetClick = (presetQuery: string) => {
    setQuery(presetQuery);
    const basePath = pathname === '/' ? '/' : '/search';
    router.replace(`${basePath}?q=${encodeURIComponent(presetQuery)}&exposure=${exposure}`);
    runSearch(presetQuery, exposure);
  };

  const filteredItems = useMemo(() => {
    if (!result) return [];
    const minEpss = Number.parseFloat(minEpssFilter) || 0;
    const cweQ = cweFilter.trim().toUpperCase();

    const filtered = result.items.filter((item) => {
      if (severityFilter !== 'ALL') {
        const sev = item.primaryCvss?.severity ?? 'UNKNOWN';
        if (sev !== severityFilter) return false;
      }
      if (minEpss > 0) {
        if (!item.epss || item.epss.probabilityPercent < minEpss) return false;
      }
      if (cweQ) {
        if (!item.cweIds.some((c) => c.includes(cweQ))) return false;
      }
      if (kevFilter === 'LISTED' && !item.kev.listed) return false;
      if (kevFilter === 'NOT_LISTED' && item.kev.listed) return false;
      if (matchFilter !== 'ALL' && item.versionMatchStatus !== matchFilter) return false;
      if (publishedAfter) {
        if (item.published < publishedAfter) return false;
      }
      return true;
    });

    if (sortBy === 'newest') {
      return [...filtered].sort((a, b) => b.published.localeCompare(a.published));
    }
    if (sortBy === 'epss') {
      return [...filtered].sort(
        (a, b) => (b.epss?.probabilityPercent ?? -1) - (a.epss?.probabilityPercent ?? -1)
      );
    }
    if (sortBy === 'cvss') {
      return [...filtered].sort(
        (a, b) => (b.primaryCvss?.baseScore ?? -1) - (a.primaryCvss?.baseScore ?? -1)
      );
    }
    return filtered;
  }, [result, severityFilter, minEpssFilter, cweFilter, kevFilter, matchFilter, publishedAfter, sortBy]);

  const totalPages = Math.max(1, Math.ceil(filteredItems.length / PAGE_SIZE));
  const pagedItems = filteredItems.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  return (
    <div className="space-y-7">
      {/* Header */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-3xl sm:text-4xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
            {heading}
          </h1>
          <p className="text-base text-[var(--text-muted)] mt-1.5 max-w-2xl">
            {subheading}
          </p>
        </div>
        {result && (
          <div className="flex items-center gap-2.5 no-print shrink-0">
            <Button
              variant="outline"
              size="sm"
              onClick={() => exportSearchResultsToCsv(result)}
            >
              <Download className="h-4 w-4" />
              CSV
            </Button>
            <Button variant="secondary" size="sm" onClick={triggerPdfPrint}>
              <Printer className="h-4 w-4" />
              PDF
            </Button>
          </div>
        )}
      </div>

      {/* Glass Search Bar */}
      <Card>
        <CardContent className="p-6 space-y-4">
          <form onSubmit={handleSubmit} className="flex flex-col md:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-[var(--text-muted)]" />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search software, version, or CVE (e.g. Nginx 1.24.0, Apache HTTP Server 2.4.49, smtp)"
                className="pl-12 h-13 text-base"
              />
            </div>
            <Select
              value={exposure}
              onChange={(e) => setExposure(e.target.value as ExposureContext)}
              className="h-13 md:w-52"
              aria-label="Exposure level"
            >
              <option value="unknown">Any Exposure</option>
              <option value="internet-facing">Internet-facing</option>
              <option value="internal">Internal only</option>
              <option value="isolated">Isolated / Offline</option>
            </Select>
            <Button type="submit" size="lg" className="h-13 px-7" disabled={loading || !query.trim()}>
              {loading ? (
                <>
                  <Loader2 className="h-5 w-5 animate-spin" />
                  Scanning...
                </>
              ) : (
                <>
                  <Search className="h-5 w-5" />
                  Check Risks
                </>
              )}
            </Button>
          </form>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-[var(--text-muted)] mr-1">
              Quick checks:
            </span>
            {QUICK_PRESETS.map((preset) => (
              <button
                key={preset.query}
                type="button"
                onClick={() => handlePresetClick(preset.query)}
                className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3.5 py-1.5 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--btn-primary-bg)] hover:text-[var(--btn-primary-text)] hover:border-transparent transition-all cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </CardContent>
      </Card>

      {error && (
        <Card className="border-rose-500/40 bg-rose-500/10">
          <CardContent className="p-5 flex items-start gap-3 text-sm text-rose-600 dark:text-rose-200">
            <AlertTriangle className="h-5 w-5 mt-0.5 shrink-0" />
            <div>
              <div className="font-semibold">Lookup failed</div>
              <p className="opacity-85 mt-0.5">{error}</p>
            </div>
          </CardContent>
        </Card>
      )}

      {loading && (
        <Card>
          <CardContent className="p-14 flex flex-col items-center justify-center gap-3 text-center">
            <Loader2 className="h-8 w-8 animate-spin text-[var(--text-primary)]" />
            <div className="text-base font-semibold text-[var(--text-primary)]">
              Checking official security databases...
            </div>
            <p className="text-sm text-[var(--text-muted)] max-w-md">
              Fetching live vulnerability data from NVD, FIRST EPSS, and CISA KEV.
            </p>
          </CardContent>
        </Card>
      )}

      {!loading && result && (
        <div className="space-y-7">
          {result.warnings.length > 0 && (
            <div className="space-y-2">
              {result.warnings.map((w, idx) => (
                <div
                  key={idx}
                  className="flex items-start gap-2.5 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-200"
                >
                  <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
                  <span>{w}</span>
                </div>
              ))}
            </div>
          )}

          {/* 5 Clean Glass KPI Cards with Professional Icons */}
          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <Card>
              <CardContent className="p-5 flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-[var(--text-muted)]">Total Found</div>
                  <div className="text-3xl font-bold font-heading text-[var(--text-primary)] mt-1.5">
                    {result.metrics.totalCves.toLocaleString()}
                  </div>
                  <div className="text-xs text-[var(--text-muted)] mt-1">
                    {result.returnedResults} loaded
                  </div>
                </div>
                <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] shrink-0">
                  <Layers className="h-5 w-5" />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-5 flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-[var(--text-muted)]">Critical Risk</div>
                  <div className="text-3xl font-bold font-heading text-rose-500 mt-1.5">
                    {result.metrics.critical}
                  </div>
                  <div className="text-xs text-[var(--text-muted)] mt-1">Severe impact</div>
                </div>
                <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-rose-500/12 border border-rose-500/25 text-rose-500 shrink-0">
                  <Flame className="h-5 w-5" />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-5 flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-[var(--text-muted)]">High Risk</div>
                  <div className="text-3xl font-bold font-heading text-orange-500 mt-1.5">
                    {result.metrics.high}
                  </div>
                  <div className="text-xs text-[var(--text-muted)] mt-1">Serious impact</div>
                </div>
                <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-orange-500/12 border border-orange-500/25 text-orange-500 shrink-0">
                  <AlertTriangle className="h-5 w-5" />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-5 flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-[var(--text-muted)]">Likely Attacked</div>
                  <div className="text-3xl font-bold font-heading text-[var(--text-primary)] mt-1.5">
                    {result.metrics.highEpss}
                  </div>
                  <div className="text-xs text-[var(--text-muted)] mt-1">50%+ EPSS chance</div>
                </div>
                <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-[var(--text-primary)] shrink-0">
                  <Zap className="h-5 w-5" />
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardContent className="p-5 flex items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-medium text-[var(--text-muted)]">Active Attacks</div>
                  <div className="text-3xl font-bold font-heading text-rose-500 mt-1.5">
                    {result.metrics.kevListed}
                  </div>
                  <div className="text-xs text-[var(--text-muted)] mt-1">CISA KEV confirmed</div>
                </div>
                <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-rose-500/12 border border-rose-500/25 text-rose-500 shrink-0">
                  <Radio className="h-5 w-5" />
                </div>
              </CardContent>
            </Card>
          </div>

          {/* RESULTS FIRST: Uncluttered Glass Table */}
          <Card>
            <CardHeader className="border-b border-[var(--border-subtle)] pb-5 space-y-4">
              <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <CardTitle className="text-xl">
                      {result.resolvedProduct
                        ? `${result.resolvedProduct.displayName}${result.resolvedProduct.version ? ` ${result.resolvedProduct.version}` : ''}`
                        : `Results for "${result.query}"`}
                    </CardTitle>
                    <span className="rounded-full border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-0.5 text-xs font-medium text-[var(--text-muted)]">
                      {filteredItems.length} shown
                    </span>
                  </div>
                  <CardDescription>
                    Vulnerability name shown first with CVE ID underneath. Click any row for plain-English details and fix steps.
                  </CardDescription>
                </div>

                {/* Clean Controls Row: Quick Pills + Filter Drawer Toggle + Sort */}
                <div className="flex flex-wrap items-center gap-2 no-print">
                  <Button
                    variant={showFilters || activeFilterCount > 0 ? 'secondary' : 'outline'}
                    size="sm"
                    onClick={() => setShowFilters((v) => !v)}
                  >
                    <SlidersHorizontal className="h-3.5 w-3.5" />
                    Filters
                    {activeFilterCount > 0 && (
                      <span className="ml-1 flex h-5 w-5 items-center justify-center rounded-full bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)] text-[10px] font-bold">
                        {activeFilterCount}
                      </span>
                    )}
                  </Button>

                  <Select
                    value={sortBy}
                    onChange={(e) => {
                      setSortBy(e.target.value as 'priority' | 'newest' | 'epss' | 'cvss');
                      setPage(1);
                    }}
                    className="h-9 rounded-xl text-xs"
                    aria-label="Sort results"
                  >
                    <option value="priority">Sort: Urgent First</option>
                    <option value="newest">Sort: Newest</option>
                    <option value="epss">Sort: Attack Chance</option>
                    <option value="cvss">Sort: Severity</option>
                  </Select>
                </div>
              </div>

              {/* Simple One-Click Quick Filter Pills */}
              <div className="flex flex-wrap items-center gap-2 no-print">
                {[
                  {
                    label: 'All Issues',
                    active: severityFilter === 'ALL' && kevFilter === 'ALL',
                    onClick: () => {
                      setSeverityFilter('ALL');
                      setKevFilter('ALL');
                      setPage(1);
                    },
                  },
                  {
                    label: `Critical (${result.metrics.critical})`,
                    active: severityFilter === 'CRITICAL',
                    onClick: () => {
                      setSeverityFilter(severityFilter === 'CRITICAL' ? 'ALL' : 'CRITICAL');
                      setPage(1);
                    },
                  },
                  {
                    label: `High (${result.metrics.high})`,
                    active: severityFilter === 'HIGH',
                    onClick: () => {
                      setSeverityFilter(severityFilter === 'HIGH' ? 'ALL' : 'HIGH');
                      setPage(1);
                    },
                  },
                  {
                    label: `Active Attacks (${result.metrics.kevListed})`,
                    active: kevFilter === 'LISTED',
                    onClick: () => {
                      setKevFilter(kevFilter === 'LISTED' ? 'ALL' : 'LISTED');
                      setPage(1);
                    },
                  },
                ].map((pill) => (
                  <button
                    key={pill.label}
                    type="button"
                    onClick={pill.onClick}
                    className={`rounded-full px-3.5 py-1.5 text-xs font-semibold transition-all cursor-pointer border ${
                      pill.active
                        ? 'bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)] border-transparent'
                        : 'bg-[var(--bg-elevated)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:border-[var(--border-strong)]'
                    }`}
                  >
                    {pill.label}
                  </button>
                ))}

                {activeFilterCount > 0 && (
                  <button
                    type="button"
                    onClick={clearFilters}
                    className="inline-flex items-center gap-1 rounded-full px-3 py-1.5 text-xs font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" />
                    Reset
                  </button>
                )}
              </div>

              {/* Collapsible Advanced Filters (hidden by default to keep UI clean!) */}
              {showFilters && (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 pt-2 no-print">
                  <Select
                    value={severityFilter}
                    onChange={(e) => {
                      setSeverityFilter(e.target.value);
                      setPage(1);
                    }}
                    className="h-10 rounded-xl text-xs"
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </Select>
                  <Select
                    value={minEpssFilter}
                    onChange={(e) => {
                      setMinEpssFilter(e.target.value);
                      setPage(1);
                    }}
                    className="h-10 rounded-xl text-xs"
                  >
                    <option value="0">Any Attack Chance</option>
                    <option value="1">1%+ likelihood</option>
                    <option value="10">10%+ likelihood</option>
                    <option value="50">50%+ likelihood</option>
                  </Select>
                  <Select
                    value={kevFilter}
                    onChange={(e) => {
                      setKevFilter(e.target.value);
                      setPage(1);
                    }}
                    className="h-10 rounded-xl text-xs"
                  >
                    <option value="ALL">All Exploit Status</option>
                    <option value="LISTED">CISA KEV Listed</option>
                    <option value="NOT_LISTED">Not in CISA KEV</option>
                  </Select>
                  <Select
                    value={matchFilter}
                    onChange={(e) => {
                      setMatchFilter(e.target.value);
                      setPage(1);
                    }}
                    className="h-10 rounded-xl text-xs"
                  >
                    <option value="ALL">All Version Matches</option>
                    <option value="confirmed">Confirmed Version</option>
                    <option value="potential">Potential Match</option>
                  </Select>
                  <Input
                    value={cweFilter}
                    onChange={(e) => {
                      setCweFilter(e.target.value);
                      setPage(1);
                    }}
                    placeholder="Weakness (CWE-22)"
                    className="h-10 rounded-xl text-xs"
                  />
                  <Input
                    type="date"
                    value={publishedAfter}
                    onChange={(e) => {
                      setPublishedAfter(e.target.value);
                      setPage(1);
                    }}
                    className="h-10 rounded-xl text-xs"
                    aria-label="Published after date"
                  />
                </div>
              )}
            </CardHeader>

            {/* Spacious 4-Column List */}
            <CardContent className="p-0">
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[15px]">
                  <thead className="border-b border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[13px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    <tr>
                      <th className="py-4 px-6">Vulnerability</th>
                      <th className="py-4 px-4">Severity</th>
                      <th className="py-4 px-4">30-Day Attack Chance</th>
                      <th className="py-4 px-6 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {pagedItems.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-14 text-center text-base text-[var(--text-muted)]">
                          No vulnerabilities match your current filters.
                        </td>
                      </tr>
                    ) : (
                      pagedItems.map((item) => {
                        const detailHref = `/cve/${item.id}?exposure=${exposure}${
                          result.resolvedProduct?.version
                            ? `&vendor=${encodeURIComponent(result.resolvedProduct.vendor)}&product=${encodeURIComponent(result.resolvedProduct.product)}&version=${encodeURIComponent(result.resolvedProduct.version)}`
                            : ''
                        }`;
                        const score = item.primaryCvss?.baseScore ?? null;
                        const epssPct = item.epss?.probabilityPercent ?? null;

                        return (
                          <tr
                            key={item.id}
                            className="group hover:bg-[var(--bg-hover)] transition-colors"
                          >
                            {/* 1. Vulnerability Name FIRST, CVE SECOND */}
                            <td className="py-5 px-6 align-top max-w-2xl">
                              <Link href={detailHref} className="block space-y-2">
                                <div className="text-[17px] font-semibold text-[var(--text-primary)] group-hover:underline leading-snug">
                                  {item.title}
                                </div>
                                <div className="flex flex-wrap items-center gap-2 text-[13px] text-[var(--text-muted)]">
                                  <span className="font-mono font-medium rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-0.5 text-[var(--text-secondary)]">
                                    {item.id}
                                  </span>
                                  {item.kev.listed && (
                                    <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 border border-rose-500/35 px-2.5 py-0.5 font-semibold text-rose-500">
                                      <ShieldAlert className="h-3.5 w-3.5" />
                                      Active Attack (CISA)
                                    </span>
                                  )}
                                  {item.versionMatchStatus === 'confirmed' && (
                                    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                                      <CheckCircle2 className="h-4 w-4" />
                                      Confirmed version
                                    </span>
                                  )}
                                  <span>· {formatDate(item.published)}</span>
                                </div>
                              </Link>
                            </td>

                            {/* 2. Severity + Mini Visual Bar */}
                            <td className="py-5 px-4 align-top whitespace-nowrap">
                              {item.primaryCvss && score !== null ? (
                                <div className="space-y-2 w-36">
                                  <div className="flex items-center justify-between gap-2">
                                    <Badge className={severityBadgeClass(item.primaryCvss.severity)}>
                                      {item.primaryCvss.severity}
                                    </Badge>
                                    <span className="text-sm font-bold text-[var(--text-primary)]">
                                      {score.toFixed(1)}
                                    </span>
                                  </div>
                                  <div className="h-2 w-full rounded-full bg-[var(--border-subtle)] overflow-hidden">
                                    <div
                                      className="h-full rounded-full"
                                      style={{
                                        width: `${Math.min(100, score * 10)}%`,
                                        backgroundColor: severityBarColor(item.primaryCvss.severity),
                                      }}
                                    />
                                  </div>
                                </div>
                              ) : (
                                <span className="text-sm text-[var(--text-muted)]">Not rated</span>
                              )}
                            </td>

                            {/* 3. 30-Day Attack Chance (Percentage + Raw 0-1 + Mini Bar) */}
                            <td className="py-5 px-4 align-top whitespace-nowrap">
                              {item.epss && epssPct !== null ? (
                                <div className="space-y-2 w-44">
                                  <div className="flex items-baseline justify-between gap-2">
                                    <span className="text-base font-bold text-[var(--text-primary)]">
                                      {formatPercent(epssPct, 2)}
                                    </span>
                                    <span className="text-xs font-mono text-[var(--text-muted)]">
                                      Raw {item.epss.score.toFixed(4)}
                                    </span>
                                  </div>
                                  <div className="h-2 w-full rounded-full bg-[var(--border-subtle)] overflow-hidden">
                                    <div
                                      className="h-full rounded-full bg-[var(--text-primary)]"
                                      style={{ width: `${Math.min(100, Math.max(3, epssPct))}%` }}
                                    />
                                  </div>
                                </div>
                              ) : (
                                <span className="text-sm text-[var(--text-muted)]">Unavailable</span>
                              )}
                            </td>

                            {/* 4. Plain-English Action Pill */}
                            <td className="py-5 px-6 align-top whitespace-nowrap text-right">
                              <Link
                                href={detailHref}
                                className="inline-flex items-center gap-2"
                              >
                                <Badge className={priorityBadgeClass(item.priority.priority)}>
                                  {priorityActionLabel(item.priority.priority)}
                                </Badge>
                                <ArrowUpRight className="h-4 w-4 text-[var(--text-muted)] group-hover:text-[var(--text-primary)] transition-colors" />
                              </Link>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {totalPages > 1 && (
                <div className="flex items-center justify-between px-6 py-4 border-t border-[var(--border-subtle)] no-print">
                  <div className="text-xs text-[var(--text-muted)]">
                    Page {page} of {totalPages} · {filteredItems.length} total
                  </div>
                  <div className="flex gap-2">
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page <= 1}
                      onClick={() => setPage((p) => Math.max(1, p - 1))}
                    >
                      Previous
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={page >= totalPages}
                      onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                    >
                      Next
                    </Button>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          {/* VISUAL GLASS CHARTS AT THE END */}
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle>Risk Severity Breakdown</CardTitle>
                <CardDescription>
                  Share of loaded vulnerabilities by official NVD severity rating.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <SeverityDistributionChart metrics={result.metrics} />
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>30-Day Attack Likelihood (FIRST EPSS)</CardTitle>
                <CardDescription>
                  How likely each group of vulnerabilities is to be exploited in the next 30 days.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <EpssDistributionChart items={result.items} />
              </CardContent>
            </Card>
          </div>
        </div>
      )}
    </div>
  );
}
