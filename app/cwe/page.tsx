'use client';

import React, { useState } from 'react';
import { Bug, ExternalLink, Loader2, Search } from 'lucide-react';
import type { CweDetails } from '@/lib/types/vulnerability';
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
} from '@/components/ui/primitives';
import { normalizeCweId } from '@/lib/utils';

const QUICK_CWES = [
  { id: 'CWE-22', label: 'Path Traversal' },
  { id: 'CWE-78', label: 'OS Command Injection' },
  { id: 'CWE-79', label: 'Cross-site Scripting (XSS)' },
  { id: 'CWE-89', label: 'SQL Injection' },
  { id: 'CWE-502', label: 'Unsafe Deserialization' },
  { id: 'CWE-787', label: 'Out-of-bounds Write' },
  { id: 'CWE-918', label: 'Server-Side Request Forgery' },
];

export default function CweExplorerPage() {
  const [cweInput, setCweInput] = useState('CWE-22');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [cwe, setCwe] = useState<CweDetails | null>(null);

  const fetchCwe = async (id: string) => {
    const normalized = normalizeCweId(id);
    if (!/^CWE-\d+$/.test(normalized)) {
      setError('Enter a valid CWE ID such as CWE-22 or 22.');
      return;
    }
    setCweInput(normalized);
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/cwe/${encodeURIComponent(normalized)}`);
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      setCwe(json as CweDetails);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch CWE details.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
          Weakness Explorer (CWE)
        </h1>
        <p className="text-base text-[var(--text-muted)] mt-1">
          Understand common security flaw types, why they happen, and how to prevent them using MITRE CWE data.
        </p>
      </div>

      <Card>
        <CardContent className="p-5 space-y-4">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              fetchCwe(cweInput);
            }}
            className="flex flex-col sm:flex-row gap-3"
          >
            <div className="relative flex-1">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--text-muted)]" />
              <Input
                value={cweInput}
                onChange={(e) => setCweInput(e.target.value)}
                placeholder="CWE-22"
                className="pl-10 font-mono"
              />
            </div>
            <Button type="submit" disabled={loading}>
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : 'Lookup CWE'}
            </Button>
          </form>
          <div className="flex flex-wrap gap-2">
            {QUICK_CWES.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => fetchCwe(item.id)}
                className="rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3.5 py-1.5 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--btn-primary-bg)] hover:text-[var(--btn-primary-text)] transition-colors cursor-pointer"
              >
                {item.label} <span className="opacity-70 font-mono ml-1">({item.id})</span>
              </button>
            ))}
          </div>
          {error && <p className="text-sm text-rose-500">{error}</p>}
        </CardContent>
      </Card>

      {cwe && (
        <Card>
          <CardHeader className="flex flex-row items-start justify-between gap-4">
            <div>
              <CardTitle className="flex items-center gap-2 text-xl">
                <Bug className="h-5 w-5" />
                <span>{cwe.name}</span>
                <span className="font-mono text-sm text-[var(--text-muted)]">({cwe.id})</span>
              </CardTitle>
              <CardDescription>Source: {cwe.source}</CardDescription>
            </div>
            <a
              href={cwe.officialUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 text-sm font-medium text-[var(--text-primary)] underline shrink-0"
            >
              cwe.mitre.org
              <ExternalLink className="h-4 w-4" />
            </a>
          </CardHeader>
          <CardContent className="space-y-4 text-sm">
            {!cwe.available ? (
              <p className="text-[var(--text-muted)]">
                Detailed definition could not be retrieved from the MITRE CWE API. Visit the official link above.
              </p>
            ) : (
              <>
                {cwe.description && (
                  <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                    <div className="text-xs uppercase font-semibold text-[var(--text-muted)]">
                      Description &amp; Root Cause
                    </div>
                    <p className="text-[var(--text-primary)] mt-1 leading-relaxed">{cwe.description}</p>
                  </div>
                )}
                {cwe.howItOccurs && (
                  <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                    <div className="text-xs uppercase font-semibold text-[var(--text-muted)]">
                      How It Occurs
                    </div>
                    <p className="text-[var(--text-secondary)] mt-1 leading-relaxed">{cwe.howItOccurs}</p>
                  </div>
                )}
                {cwe.potentialImpact && (
                  <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                    <div className="text-xs uppercase font-semibold text-[var(--text-muted)]">
                      Potential Impact
                    </div>
                    <p className="text-[var(--text-secondary)] mt-1 leading-relaxed">{cwe.potentialImpact}</p>
                  </div>
                )}
                {cwe.preventionMethods.length > 0 && (
                  <div className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                    <div className="text-xs uppercase font-semibold text-[var(--text-muted)]">
                      Prevention Methods
                    </div>
                    <ul className="mt-2 space-y-1.5 list-disc list-inside text-[var(--text-secondary)]">
                      {cwe.preventionMethods.map((m, i) => (
                        <li key={i} className="leading-relaxed">{m}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
