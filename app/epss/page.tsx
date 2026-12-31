'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  ArrowUpRight,
  Loader2,
  Search,
  ShieldAlert,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import type {
  EpssData,
  EpssHistoryData,
  SearchQueryResult,
  VulnerabilitySummary,
} from '@/lib/types/vulnerability';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
} from '@/components/ui/primitives';
import {
  EpssDistributionChart,
  EpssHistoryChart,
} from '@/components/charts/RiskCharts';
import { formatPercent, isCveId, normalizeCveId } from '@/lib/utils';

const EPSS_PRESETS = [
  { label: 'Apache HTTP Server 2.4.49', query: 'Apache HTTP Server 2.4.49' },
  { label: 'Apache Tomcat 9.0.80', query: 'Apache Tomcat 9.0.80' },
  { label: 'Nginx 1.24.0', query: 'Nginx 1.24.0' },
  { label: 'SMTP', query: 'smtp' },
  { label: 'CVE-2021-41773', query: 'CVE-2021-41773' },
  { label: 'CVE-2021-44228', query: 'CVE-2021-44228' },
];

function getRiskTier(pct: number): {
  label: string;
  color: string;
  stroke: string;
  summary: string;
} {
  if (pct >= 75) {
    return {
      label: 'Extreme Likelihood',
      color: 'text-rose-600 dark:text-rose-400',
      stroke: '#e11d48',
      summary: 'Attackers are heavily targeting or expected to target this flaw imminently.',
    };
  }
  if (pct >= 30) {
    return {
      label: 'High Likelihood',
      color: 'text-orange-600 dark:text-orange-400',
      stroke: '#ea580c',
      summary: 'Significant real-world exploitation probability within the next 30 days.',
    };
  }
  if (pct >= 10) {
    return {
      label: 'Elevated Likelihood',
      color: 'text-amber-600 dark:text-amber-400',
      stroke: '#d97706',
      summary: 'Above-average chance of exploitation; prioritize patching on exposed systems.',
    };
  }
  if (pct >= 1) {
    return {
      label: 'Moderate Likelihood',
      color: 'text-[var(--text-primary)]',
      stroke: 'currentColor',
      summary: 'Lower near-term probability, though still worth addressing during normal patch cycles.',
    };
  }
  return {
    label: 'Low Likelihood',
    color: 'text-emerald-600 dark:text-emerald-400',
    stroke: '#059669',
    summary: 'Unlikely to be exploited in the next 30 days based on current threat signals.',
  };
}

function RadialLikelihoodGauge({
  probabilityPercent,
  rawScore,
}: {
  probabilityPercent: number;
  rawScore: number;
}) {
  const tier = getRiskTier(probabilityPercent);
  const size = 176;
  const strokeWidth = 12;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.min(100, Math.max(0, probabilityPercent));
  const offset = circumference - (clamped / 100) * circumference;

  return (
    <div className="relative flex flex-col items-center justify-center shrink-0">
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--border-subtle)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={tier.stroke}
          strokeWidth={strokeWidth}
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
          className="transition-all duration-500"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <div className="text-2xl font-bold font-heading text-[var(--text-primary)]">
          {probabilityPercent >= 10
            ? `${probabilityPercent.toFixed(2)}%`
            : `${probabilityPercent.toFixed(3)}%`}
        </div>
        <div className="text-[11px] font-mono text-[var(--text-muted)] mt-0.5">
          Raw {rawScore.toFixed(5)}
        </div>
      </div>
    </div>
  );
}

export default function EpssIntelligencePage() {
  const [queryInput, setQueryInput] = useState('CVE-2021-41773');
  const [loading, setLoading] = useState(false);
  const [trendLoading, setTrendLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Selected single vulnerability EPSS spotlight
  const [selectedTitle, setSelectedTitle] = useState<string | null>(null);
  const [selectedCve, setSelectedCve] = useState<string | null>(null);
  const [current, setCurrent] = useState<EpssData | null>(null);
  const [history, setHistory] = useState<EpssHistoryData | null>(null);

  // Product / keyword search results
  const [searchResult, setSearchResult] = useState<SearchQueryResult | null>(null);

  async function loadCveSpotlight(cveId: string, titleOverride?: string) {
    const id = normalizeCveId(cveId);
    setSelectedCve(id);
    if (titleOverride) setSelectedTitle(titleOverride);
    setTrendLoading(true);
    try {
      const [curRes, histRes] = await Promise.all([
        fetch(`/api/epss/${encodeURIComponent(id)}`),
        fetch(`/api/epss/history/${encodeURIComponent(id)}`),
      ]);
      const curJson = await curRes.json();
      const histJson = await histRes.json();
      setCurrent(curJson.data ?? null);
      setHistory(histJson.available ? (histJson as EpssHistoryData) : null);

      if (!titleOverride) {
        // Fetch plain-English title in background from /api/search?q=CVE-...
        fetch(`/api/search?q=${encodeURIComponent(id)}`)
          .then((r) => (r.ok ? r.json() : null))
          .then((d: SearchQueryResult | null) => {
            if (d?.items?.[0]?.title) setSelectedTitle(d.items[0].title);
          })
          .catch(() => {});
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load EPSS trend.');
    } finally {
      setTrendLoading(false);
    }
  }

  async function runLookup(rawQuery: string) {
    const trimmed = rawQuery.trim();
    if (!trimmed) return;
    setLoading(true);
    setError(null);

    try {
      if (isCveId(trimmed)) {
        setSearchResult(null);
        setSelectedTitle(null);
        await loadCveSpotlight(trimmed);
      } else {
        const res = await fetch(`/api/search?q=${encodeURIComponent(trimmed)}`);
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
        const typed = json as SearchQueryResult;
        setSearchResult(typed);

        // Pick the highest-EPSS vulnerability to spotlight immediately
        const sortedByEpss = [...typed.items].sort(
          (a, b) => (b.epss?.probabilityPercent ?? -1) - (a.epss?.probabilityPercent ?? -1)
        );
        const top = sortedByEpss[0];
        if (top) {
          await loadCveSpotlight(top.id, top.title);
        } else {
          setSelectedCve(null);
          setSelectedTitle(null);
          setCurrent(null);
          setHistory(null);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to query EPSS intelligence.');
    } finally {
      setLoading(false);
    }
  }

  // Auto-load initial example on first mount so the page is immediately rich and interactive
  useEffect(() => {
    runLookup('CVE-2021-41773');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const rankedItems: VulnerabilitySummary[] = searchResult
    ? [...searchResult.items].sort(
        (a, b) => (b.epss?.probabilityPercent ?? -1) - (a.epss?.probabilityPercent ?? -1)
      )
    : [];

  // Compute 30-day trend statistics
  const pts = history?.points ?? [];
  const firstPt = pts[0];
  const lastPt = pts[pts.length - 1];
  const delta30d =
    firstPt && lastPt ? lastPt.probabilityPercent - firstPt.probabilityPercent : null;
  const max30d = pts.length > 0 ? Math.max(...pts.map((p) => p.probabilityPercent)) : null;
  const min30d = pts.length > 0 ? Math.min(...pts.map((p) => p.probabilityPercent)) : null;
  const tier = current ? getRiskTier(current.probabilityPercent) : null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-3xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
          Attack Likelihood (EPSS Intelligence)
        </h1>
        <p className="text-base text-[var(--text-muted)] mt-1 max-w-3xl">
          Search by any software name, version, keyword, or CVE ID to see the real-world 30-day exploitation probability from FIRST and how it is trending.
        </p>
      </div>

      {/* Unified Search Bar */}
      <Card>
        <CardContent className="p-6 space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              runLookup(queryInput);
            }}
            className="flex flex-col sm:flex-row gap-3"
          >
            <div className="relative flex-1">
              <Search className="absolute left-4 top-1/2 -translate-y-1/2 h-5 w-5 text-[var(--text-muted)]" />
              <Input
                value={queryInput}
                onChange={(e) => setQueryInput(e.target.value)}
                placeholder="Type software name, keyword, or CVE ID (e.g. Apache Tomcat 9.0.80, smtp, CVE-2021-41773)"
                className="pl-12 h-12 text-base"
              />
            </div>
            <Button type="submit" size="lg" disabled={loading || !queryInput.trim()}>
              {loading ? (
                <>
                  <Loader2 className="h-5 w-5 animate-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Activity className="h-5 w-5" />
                  Check Likelihood
                </>
              )}
            </Button>
          </form>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs font-medium text-[var(--text-muted)] mr-1">
              Try an example:
            </span>
            {EPSS_PRESETS.map((preset) => (
              <button
                key={preset.query}
                type="button"
                onClick={() => {
                  setQueryInput(preset.query);
                  runLookup(preset.query);
                }}
                className="rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--btn-primary-bg)] hover:text-[var(--btn-primary-text)] transition-colors cursor-pointer"
              >
                {preset.label}
              </button>
            ))}
          </div>
          {error && <p className="text-sm text-rose-500">{error}</p>}
        </CardContent>
      </Card>

      {loading && (
        <Card>
          <CardContent className="p-12 flex flex-col items-center justify-center gap-3 text-center">
            <Loader2 className="h-8 w-8 animate-spin text-[var(--text-primary)]" />
            <div className="text-base font-semibold text-[var(--text-primary)]">
              Retrieving live EPSS scores and 30-day trend...
            </div>
          </CardContent>
        </Card>
      )}

      {/* Spotlight Card: Radial Gauge + Plain-English Explanation + 30-Day Trend Graph */}
      {!loading && selectedCve && (
        <div className="space-y-6">
          <Card>
            <CardContent className="p-6 lg:p-8">
              <div className="flex flex-col lg:flex-row lg:items-center gap-8">
                {/* Left: Radial Gauge */}
                {current ? (
                  <RadialLikelihoodGauge
                    probabilityPercent={current.probabilityPercent}
                    rawScore={current.score}
                  />
                ) : (
                  <div className="h-44 w-44 rounded-full border-2 border-dashed border-[var(--border-strong)] flex items-center justify-center text-center text-xs text-[var(--text-muted)] p-4 shrink-0">
                    EPSS data unavailable
                  </div>
                )}

                {/* Right: Plain-English Breakdown */}
                <div className="flex-1 space-y-4 min-w-0">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="space-y-1.5">
                      <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                        Selected Vulnerability Spotlight
                      </div>
                      <h2 className="text-xl sm:text-2xl font-bold font-heading text-[var(--text-primary)] leading-snug">
                        {selectedTitle ?? selectedCve}
                      </h2>
                      <div className="flex flex-wrap items-center gap-2 pt-0.5">
                        <span className="font-mono text-xs font-semibold rounded-md border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[var(--text-primary)]">
                          {selectedCve}
                        </span>
                        {tier && (
                          <Badge className="border-[var(--border-strong)] bg-[var(--bg-elevated)]">
                            <span className={tier.color}>{tier.label}</span>
                          </Badge>
                        )}
                        {current && (
                          <span className="text-xs text-[var(--text-muted)]">
                            Scored {current.date} · FIRST EPSS
                          </span>
                        )}
                      </div>
                    </div>

                    <Link href={`/cve/${selectedCve}`}>
                      <Button variant="outline" size="sm">
                        Full Vulnerability Report
                        <ArrowUpRight className="h-4 w-4" />
                      </Button>
                    </Link>
                  </div>

                  {current && tier ? (
                    <p className="text-sm sm:text-base text-[var(--text-secondary)] leading-relaxed">
                      There is a{' '}
                      <strong className="text-[var(--text-primary)]">
                        {formatPercent(current.probabilityPercent, 3)}
                      </strong>{' '}
                      estimated chance that attackers will exploit this vulnerability in the next 30 days — ranking higher than{' '}
                      <strong className="text-[var(--text-primary)]">
                        {current.percentile.toFixed(2)}%
                      </strong>{' '}
                      of all tracked vulnerabilities. {tier.summary}
                    </p>
                  ) : (
                    <p className="text-sm text-[var(--text-muted)]">
                      FIRST has not published an EPSS score for this CVE yet. Missing data is never treated as 0%.
                    </p>
                  )}

                  {/* 5 Prominent Metrics: Percentage & Raw Score side-by-side */}
                  <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3 pt-1">
                    <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] p-3.5">
                      <div className="text-xs font-medium text-[var(--text-muted)]">EPSS Probability (%)</div>
                      <div className="text-xl font-bold font-heading text-[var(--text-primary)] mt-1">
                        {current ? formatPercent(current.probabilityPercent, 3) : '—'}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] mt-0.5">30-day attack chance</div>
                    </div>
                    <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--bg-elevated)] p-3.5">
                      <div className="text-xs font-medium text-[var(--text-muted)]">Raw EPSS Score (0–1)</div>
                      <div className="text-xl font-bold font-mono text-[var(--text-primary)] mt-1">
                        {current ? current.score.toFixed(5) : '—'}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] mt-0.5">Official 0 to 1 scale</div>
                    </div>
                    <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3.5">
                      <div className="text-xs font-medium text-[var(--text-muted)]">Percentile Rank</div>
                      <div className="text-xl font-bold font-heading text-[var(--text-primary)] mt-1">
                        {current ? `${current.percentile.toFixed(2)}th` : '—'}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] mt-0.5">vs. all scored CVEs</div>
                    </div>
                    <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3.5">
                      <div className="text-xs font-medium text-[var(--text-muted)]">30-Day Trend</div>
                      <div className="text-lg font-bold font-heading text-[var(--text-primary)] mt-1 flex items-center gap-1.5">
                        {delta30d === null ? (
                          '—'
                        ) : Math.abs(delta30d) < 0.001 ? (
                          'Stable'
                        ) : delta30d > 0 ? (
                          <>
                            <TrendingUp className="h-4 w-4 text-rose-500" />
                            +{delta30d.toFixed(3)}%
                          </>
                        ) : (
                          <>
                            <TrendingDown className="h-4 w-4 text-emerald-500" />
                            {delta30d.toFixed(3)}%
                          </>
                        )}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] mt-0.5">{pts.length} days tracked</div>
                    </div>
                    <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3.5">
                      <div className="text-xs font-medium text-[var(--text-muted)]">30-Day Range</div>
                      <div className="text-base font-bold font-heading text-[var(--text-primary)] mt-1.5">
                        {min30d !== null && max30d !== null
                          ? `${min30d.toFixed(2)}% – ${max30d.toFixed(2)}%`
                          : '—'}
                      </div>
                      <div className="text-[11px] text-[var(--text-muted)] mt-0.5">Min to max probability</div>
                    </div>
                  </div>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* 30-Day Historical Area Graph */}
          <Card>
            <CardHeader>
              <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                <div>
                  <CardTitle>30-Day Attack Likelihood Trend ({selectedCve})</CardTitle>
                  <CardDescription>
                    Daily probability progression over the past {pts.length} days from FIRST EPSS time-series API.
                  </CardDescription>
                </div>
                {trendLoading && (
                  <span className="inline-flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    Updating chart...
                  </span>
                )}
              </div>
            </CardHeader>
            <CardContent>
              <EpssHistoryChart points={pts} />
            </CardContent>
          </Card>
        </div>
      )}

      {/* Ranked Software / Keyword Matches (when searching normal words or products) */}
      {!loading && searchResult && (
        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>
                Highest-Likelihood Vulnerabilities for &ldquo;{searchResult.query}&rdquo;
              </CardTitle>
              <CardDescription>
                Ranked from highest to lowest 30-day attack chance. Click any item to inspect its 30-day trend graph above.
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              {rankedItems.length === 0 ? (
                <div className="p-10 text-center text-sm text-[var(--text-muted)]">
                  No matching vulnerabilities found for &ldquo;{searchResult.query}&rdquo;.
                </div>
              ) : (
                <div className="divide-y divide-[var(--border-subtle)]">
                  {rankedItems.slice(0, 20).map((item) => {
                    const pct = item.epss?.probabilityPercent ?? null;
                    const isSelected = selectedCve === item.id;
                    return (
                      <div
                        key={item.id}
                        onClick={() => loadCveSpotlight(item.id, item.title)}
                        className={`p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4 cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-[var(--bg-elevated)] border-l-4 border-l-[var(--text-primary)]'
                            : 'hover:bg-[var(--bg-hover)]'
                        }`}
                      >
                        <div className="space-y-1.5 min-w-0 flex-1">
                          <div className="text-base font-semibold text-[var(--text-primary)] leading-snug">
                            {item.title}
                          </div>
                          <div className="flex flex-wrap items-center gap-2 text-xs text-[var(--text-muted)]">
                            <span className="font-mono rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2 py-0.5 text-[var(--text-secondary)]">
                              {item.id}
                            </span>
                            {item.kev.listed && (
                              <Badge className="bg-rose-600/15 text-rose-600 dark:text-rose-300 border-rose-500/40">
                                <ShieldAlert className="h-3 w-3" />
                                Confirmed Active Attack
                              </Badge>
                            )}
                            {item.primaryCvss && (
                              <span>
                                Severity: {item.primaryCvss.severity} ({item.primaryCvss.baseScore.toFixed(1)}/10)
                              </span>
                            )}
                          </div>
                        </div>

                        <div className="flex items-center gap-5 shrink-0">
                          {/* Visual Probability Meter with Percentage + Raw Score */}
                          <div className="w-52 space-y-1.5">
                            <div className="flex items-baseline justify-between text-sm">
                              <span className="font-bold text-[var(--text-primary)]">
                                {pct !== null ? formatPercent(pct, 3) : 'Unavailable'}
                              </span>
                              <span className="text-xs font-mono text-[var(--text-muted)]">
                                {item.epss ? `Raw ${item.epss.score.toFixed(5)}` : '—'}
                              </span>
                            </div>
                            <div className="h-2 w-full rounded-full bg-[var(--border-subtle)] overflow-hidden">
                              <div
                                className="h-full rounded-full transition-all"
                                style={{
                                  width: `${pct !== null ? Math.min(100, Math.max(2, pct)) : 0}%`,
                                  backgroundColor:
                                    pct !== null ? getRiskTier(pct).stroke : 'transparent',
                                }}
                              />
                            </div>
                          </div>

                          <Link
                            href={`/cve/${item.id}`}
                            onClick={(e) => e.stopPropagation()}
                            className="text-xs font-semibold text-[var(--text-primary)] hover:underline inline-flex items-center gap-1"
                          >
                            Details
                            <ArrowUpRight className="h-3.5 w-3.5" />
                          </Link>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </CardContent>
          </Card>

          {/* Distribution Chart at the Bottom */}
          <Card>
            <CardHeader>
              <CardTitle>EPSS Likelihood Distribution for &ldquo;{searchResult.query}&rdquo;</CardTitle>
              <CardDescription>
                Breakdown of all loaded vulnerabilities by their 30-day attack chance.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <EpssDistributionChart items={searchResult.items} />
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
