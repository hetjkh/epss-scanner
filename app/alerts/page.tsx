'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  AlertTriangle,
  ArrowUpRight,
  BellRing,
  Clock,
  ExternalLink,
  Loader2,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import type { AlertsResponse, AlertsTab } from '@/lib/services/alertsService';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/primitives';
import { formatDate, formatPercent, severityBadgeClass } from '@/lib/utils';

const TABS: Array<{
  id: AlertsTab;
  label: string;
  sublabel: string;
}> = [
  {
    id: 'kev',
    label: 'Newly Exploited',
    sublabel: 'CISA KEV',
  },
  {
    id: 'recent',
    label: 'Recently Published',
    sublabel: 'NVD · Last 7 days',
  },
  {
    id: 'advisories',
    label: 'Advisories',
    sublabel: 'CISA / CERT-In',
  },
];

export default function AlertsPage() {
  const [tab, setTab] = useState<AlertsTab>('kev');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<AlertsResponse | null>(null);

  const loadAlerts = async (targetTab: AlertsTab) => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/alerts?tab=${targetTab}`);
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      setData(json as AlertsResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load latest security alerts.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts(tab);
  }, [tab]);

  return (
    <div className="space-y-7">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-3">
        <div>
          <h1 className="text-3xl sm:text-4xl font-bold tracking-tight font-heading text-[var(--text-primary)] flex items-center gap-3">
            <BellRing className="h-8 w-8" />
            Latest Security Alerts
          </h1>
          <p className="text-base text-[var(--text-muted)] mt-1.5 max-w-3xl">
            Live feed of newly exploited flaws, recent CVEs, and official security advisories (CIVN, CIAD, and CISA) with CVSS &amp; EPSS enrichment.
          </p>
        </div>

        <Button
          variant="outline"
          size="sm"
          onClick={() => loadAlerts(tab)}
          disabled={loading}
          className="shrink-0"
        >
          <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </Button>
      </div>

      {/* 3 Simple Filter Pills */}
      <div className="flex flex-wrap items-center gap-2.5">
        {TABS.map((t) => {
          const active = tab === t.id;
          return (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`rounded-full border px-5 py-2.5 text-sm font-semibold transition-all cursor-pointer flex items-center gap-2 ${
                active
                  ? 'bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)] border-transparent shadow-sm'
                  : 'glass-surface text-[var(--text-secondary)] border-[var(--border-subtle)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]'
              }`}
            >
              <span>{t.label}</span>
              <span
                className={`text-xs font-normal ${
                  active ? 'opacity-80' : 'text-[var(--text-muted)]'
                }`}
              >
                {t.sublabel}
              </span>
            </button>
          );
        })}
      </div>

      {/* Warnings */}
      {data?.warnings && data.warnings.length > 0 && (
        <div className="space-y-2">
          {data.warnings.map((w, i) => (
            <div
              key={i}
              className="flex items-start gap-2.5 rounded-2xl border border-amber-500/35 bg-amber-500/10 px-4 py-3 text-sm text-amber-800 dark:text-amber-200"
            >
              <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      )}

      {error && (
        <Card className="border-rose-500/40 bg-rose-500/10">
          <CardContent className="p-5 text-sm text-rose-600 dark:text-rose-200">
            {error}
          </CardContent>
        </Card>
      )}

      {/* Alerts List */}
      <Card>
        <CardHeader className="border-b border-[var(--border-subtle)] pb-4">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div>
              <CardTitle>
                {TABS.find((t) => t.id === tab)?.label}{' '}
                {data ? `(${data.items.length})` : ''}
              </CardTitle>
              <CardDescription>{data?.sourceNote ?? 'Loading official feeds...'}</CardDescription>
            </div>
            {data && (
              <span className="inline-flex items-center gap-1.5 text-xs text-[var(--text-muted)]">
                <Clock className="h-3.5 w-3.5" />
                Updated {formatDate(data.fetchedAt)}
              </span>
            )}
          </div>
        </CardHeader>

        <CardContent className="p-0">
          {loading ? (
            <div className="p-16 flex flex-col items-center justify-center gap-3 text-center">
              <Loader2 className="h-8 w-8 animate-spin text-[var(--text-primary)]" />
              <div className="text-base font-semibold text-[var(--text-primary)]">
                Fetching latest security alerts...
              </div>
            </div>
          ) : !data || data.items.length === 0 ? (
            <div className="p-14 text-center text-base text-[var(--text-muted)]">
              No alerts available from this source right now.
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-subtle)]">
              {data.items.map((alert) => {
                const primaryCve = alert.linkedCves[0] ?? null;

                return (
                  <div
                    key={alert.id}
                    className="p-6 hover:bg-[var(--bg-hover)] transition-colors space-y-3"
                  >
                    <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
                      {/* Left: Title, Source Badge & Plain Summary */}
                      <div className="space-y-2 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <Badge className="bg-[var(--bg-elevated)] text-[var(--text-primary)] border-[var(--border-strong)]">
                            {alert.source}
                          </Badge>
                          {alert.advisoryCode && (
                            <span className="font-mono font-semibold rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-0.5 text-[var(--text-secondary)]">
                              {alert.advisoryCode}
                            </span>
                          )}
                          {primaryCve?.kevListed && (
                            <Badge className="bg-rose-500/15 text-rose-500 border-rose-500/35">
                              <ShieldAlert className="h-3.5 w-3.5" />
                              Active Attack
                            </Badge>
                          )}
                          <span className="text-[var(--text-muted)]">
                            {formatDate(alert.date)}
                          </span>
                          {alert.dueDate && (
                            <span className="text-amber-600 dark:text-amber-300 font-medium">
                              · Fix due {alert.dueDate}
                            </span>
                          )}
                        </div>

                        <h3 className="text-[17px] font-semibold font-heading text-[var(--text-primary)] leading-snug">
                          {primaryCve ? (
                            <Link
                              href={`/cve/${primaryCve.cveId}`}
                              className="hover:underline"
                            >
                              {alert.title}
                            </Link>
                          ) : alert.url ? (
                            <a
                              href={alert.url}
                              target="_blank"
                              rel="noreferrer"
                              className="hover:underline"
                            >
                              {alert.title}
                            </a>
                          ) : (
                            alert.title
                          )}
                        </h3>

                        <p className="text-[15px] text-[var(--text-secondary)] leading-relaxed line-clamp-2 max-w-4xl">
                          {alert.summary}
                        </p>

                        {/* Extracted CVE Pills with EPSS/CVSS when available */}
                        {alert.hasCve ? (
                          <div className="flex flex-wrap items-center gap-2 pt-1">
                            {alert.linkedCves.map((c) => (
                              <Link
                                key={c.cveId}
                                href={`/cve/${c.cveId}`}
                                className="inline-flex items-center gap-2 rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-1 text-xs hover:border-[var(--text-primary)] transition-colors"
                              >
                                <span className="font-mono font-semibold text-[var(--text-primary)]">
                                  {c.cveId}
                                </span>
                                {c.cvss && (
                                  <Badge className={`${severityBadgeClass(c.cvss.severity)} py-0 px-2 text-[11px]`}>
                                    {c.cvss.baseScore.toFixed(1)}
                                  </Badge>
                                )}
                                {c.epss && (
                                  <span className="text-[var(--text-muted)] font-medium">
                                    EPSS {formatPercent(c.epss.probabilityPercent, 2)}{' '}
                                    <span className="font-mono opacity-80">
                                      ({c.epss.score.toFixed(4)})
                                    </span>
                                  </span>
                                )}
                              </Link>
                            ))}
                          </div>
                        ) : (
                          <div className="text-xs text-[var(--text-muted)] pt-1">
                            No CVE ID linked yet — CVSS / EPSS unavailable. Open the official advisory for full details.
                          </div>
                        )}
                      </div>

                      {/* Right: Action Link */}
                      <div className="flex items-center gap-2 shrink-0 self-start">
                        {primaryCve && (
                          <Link href={`/cve/${primaryCve.cveId}`}>
                            <Button variant="secondary" size="sm">
                              Inspect
                              <ArrowUpRight className="h-3.5 w-3.5" />
                            </Button>
                          </Link>
                        )}
                        {alert.url && (
                          <a href={alert.url} target="_blank" rel="noreferrer">
                            <Button variant="outline" size="sm">
                              Source
                              <ExternalLink className="h-3.5 w-3.5" />
                            </Button>
                          </a>
                        )}
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
