'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { Download, FileBarChart2, Printer } from 'lucide-react';
import type { SearchQueryResult } from '@/lib/types/vulnerability';
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/primitives';
import { exportSearchResultsToCsv, triggerPdfPrint } from '@/lib/client/export';
import { loadLastSearchResult } from '@/lib/client/history';
import { formatDate } from '@/lib/utils';

export default function ReportsPage() {
  const [lastResult, setLastResult] = useState<SearchQueryResult | null>(null);

  useEffect(() => {
    setLastResult(loadLastSearchResult());
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
          Reports &amp; Exports
        </h1>
        <p className="text-base text-[var(--text-muted)] mt-1">
          Download your latest vulnerability findings as a spreadsheet (CSV) or print-ready PDF report.
        </p>
      </div>

      {!lastResult ? (
        <Card>
          <CardContent className="p-12 text-center space-y-3">
            <FileBarChart2 className="h-8 w-8 text-[var(--text-muted)] mx-auto" />
            <div className="text-base font-semibold text-[var(--text-primary)]">No active assessment report</div>
            <p className="text-sm text-[var(--text-muted)] max-w-md mx-auto">
              Run a search on the Dashboard first. Your latest results will be ready for CSV and PDF export here.
            </p>
            <Link href="/" className="inline-block">
              <Button size="sm">Run Vulnerability Check</Button>
            </Link>
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>Latest Assessment: {lastResult.query}</CardTitle>
            <CardDescription>
              Generated {formatDate(lastResult.timestamp)} · {lastResult.returnedResults} vulnerabilities loaded
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-5">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                <div className="text-xs text-[var(--text-muted)]">Total Found</div>
                <div className="text-2xl font-bold font-heading text-[var(--text-primary)] mt-1">
                  {lastResult.metrics.totalCves}
                </div>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                <div className="text-xs text-[var(--text-muted)]">Critical</div>
                <div className="text-2xl font-bold font-heading text-rose-600 dark:text-rose-400 mt-1">
                  {lastResult.metrics.critical}
                </div>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                <div className="text-xs text-[var(--text-muted)]">High</div>
                <div className="text-2xl font-bold font-heading text-orange-600 dark:text-orange-400 mt-1">
                  {lastResult.metrics.high}
                </div>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                <div className="text-xs text-[var(--text-muted)]">High Attack Chance</div>
                <div className="text-2xl font-bold font-heading text-[var(--text-primary)] mt-1">
                  {lastResult.metrics.highEpss}
                </div>
              </div>
              <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                <div className="text-xs text-[var(--text-muted)]">Active Attacks (KEV)</div>
                <div className="text-2xl font-bold font-heading text-rose-600 dark:text-rose-400 mt-1">
                  {lastResult.metrics.kevListed}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap gap-3 no-print">
              <Button onClick={() => exportSearchResultsToCsv(lastResult)}>
                <Download className="h-4 w-4" />
                Download CSV Report
              </Button>
              <Button variant="secondary" onClick={triggerPdfPrint}>
                <Printer className="h-4 w-4" />
                Print / Save as PDF
              </Button>
              <Link href={`/?q=${encodeURIComponent(lastResult.query)}`}>
                <Button variant="outline">Back to Results</Button>
              </Link>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
