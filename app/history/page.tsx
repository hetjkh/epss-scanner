'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { History, Trash2 } from 'lucide-react';
import type { ScanHistoryItem } from '@/lib/types/vulnerability';
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/primitives';
import { clearScanHistory, loadScanHistory } from '@/lib/client/history';
import { formatDate } from '@/lib/utils';

export default function ScanHistoryPage() {
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);

  useEffect(() => {
    setHistory(loadScanHistory());
  }, []);

  const handleClear = () => {
    clearScanHistory();
    setHistory([]);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-2">
        <div>
          <h1 className="text-3xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
            Scan History
          </h1>
          <p className="text-base text-[var(--text-muted)] mt-1">
            Recent software, version, and CVE checks saved in your browser.
          </p>
        </div>
        {history.length > 0 && (
          <Button variant="outline" size="sm" onClick={handleClear}>
            <Trash2 className="h-4 w-4" />
            Clear History
          </Button>
        )}
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Past Assessments ({history.length})</CardTitle>
          <CardDescription>Click any entry to re-run the live lookup.</CardDescription>
        </CardHeader>
        <CardContent>
          {history.length === 0 ? (
            <div className="py-12 text-center space-y-2">
              <History className="h-8 w-8 text-[var(--text-muted)] mx-auto" />
              <div className="text-base font-medium text-[var(--text-primary)]">No scan history yet</div>
              <p className="text-sm text-[var(--text-muted)]">
                Run a search from the Dashboard to start tracking assessments.
              </p>
              <Link href="/" className="inline-block pt-2">
                <Button size="sm">Go to Dashboard</Button>
              </Link>
            </div>
          ) : (
            <div className="divide-y divide-[var(--border-subtle)]">
              {history.map((item) => (
                <div
                  key={item.id}
                  className="py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
                >
                  <div>
                    <Link
                      href={`/?q=${encodeURIComponent(item.query)}&exposure=${item.exposureContext}`}
                      className="text-base font-semibold text-[var(--text-primary)] hover:underline"
                    >
                      {item.query}
                    </Link>
                    <div className="text-xs text-[var(--text-muted)] mt-0.5">
                      {formatDate(item.timestamp)} · Mode: {item.mode} · Exposure: {item.exposureContext}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-4 text-sm font-medium">
                    <span className="text-[var(--text-primary)]">{item.totalCves} Total</span>
                    <span className="text-rose-600 dark:text-rose-400">{item.critical} Critical</span>
                    <span className="text-orange-600 dark:text-orange-400">{item.high} High</span>
                    <span className="text-[var(--text-muted)]">{item.kevListed} Active KEV</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
