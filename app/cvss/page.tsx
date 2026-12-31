'use client';

import React, { useState } from 'react';
import { Loader2, Search } from 'lucide-react';
import type { CvssAssessment } from '@/lib/types/vulnerability';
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
import { formatDate, isCveId, normalizeCveId, severityBadgeClass } from '@/lib/utils';

interface CvssApiPayload {
  cveId: string;
  lastModified: string;
  fetchedAt: string;
  assessments: CvssAssessment[];
  note: string;
}

export default function CvssAssessmentPage() {
  const [cveInput, setCveInput] = useState('CVE-2021-41773');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<CvssApiPayload | null>(null);

  const handleLookup = async (e?: React.FormEvent) => {
    e?.preventDefault();
    const id = normalizeCveId(cveInput);
    if (!isCveId(id)) {
      setError('Enter a valid CVE ID (e.g. CVE-2021-41773).');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`/api/cvss/${encodeURIComponent(id)}`);
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
      setData(json as CvssApiPayload);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to fetch CVSS data.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
          CVSS Severity Assessment
        </h1>
        <p className="text-base text-[var(--text-muted)] mt-1">
          Inspect official CVSS v2.0, v3.0, v3.1, and v4.0 scores separately by source. Different versions are never averaged.
        </p>
      </div>

      <Card>
        <CardContent className="p-5">
          <form onSubmit={handleLookup} className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--text-muted)]" />
              <Input
                value={cveInput}
                onChange={(e) => setCveInput(e.target.value)}
                placeholder="CVE-2021-41773"
                className="pl-10 font-mono"
              />
            </div>
            <Button type="submit" disabled={loading}>
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : 'Fetch CVSS'}
            </Button>
          </form>
          {error && <p className="text-sm text-rose-500 mt-2">{error}</p>}
        </CardContent>
      </Card>

      {data && (
        <Card>
          <CardHeader>
            <CardTitle className="font-mono">{data.cveId}</CardTitle>
            <CardDescription>
              {data.note} · NVD Last Modified: {formatDate(data.lastModified)}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {data.assessments.length === 0 ? (
              <div className="py-6 text-center text-sm text-[var(--text-muted)]">
                CVSS not available for this CVE from NVD.
              </div>
            ) : (
              data.assessments.map((cvss, idx) => (
                <div
                  key={`${cvss.version}-${cvss.source}-${idx}`}
                  className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 space-y-3"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-base font-semibold text-[var(--text-primary)]">
                        CVSS v{cvss.version}
                      </span>
                      <Badge className={severityBadgeClass(cvss.severity)}>
                        {cvss.baseScore.toFixed(1)} / 10 · {cvss.severity}
                      </Badge>
                      <Badge className="bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-strong)]">
                        {cvss.type}
                      </Badge>
                    </div>
                    <span className="text-xs text-[var(--text-muted)]">Source: {cvss.source}</span>
                  </div>
                  <code className="block text-xs font-mono text-[var(--text-muted)] break-all">
                    {cvss.vectorString}
                  </code>
                  <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-sm">
                    {[
                      ['Attack Vector', cvss.attackVector ?? cvss.accessVector],
                      ['Complexity', cvss.attackComplexity ?? cvss.accessComplexity],
                      ['Privileges', cvss.privilegesRequired ?? cvss.authentication],
                      ['Interaction', cvss.userInteraction],
                      ['Scope', cvss.scope],
                      ['Confidentiality', cvss.confidentialityImpact ?? cvss.vulnerableSystemConfidentiality],
                      ['Integrity', cvss.integrityImpact ?? cvss.vulnerableSystemIntegrity],
                      ['Availability', cvss.availabilityImpact ?? cvss.vulnerableSystemAvailability],
                    ]
                      .filter(([, v]) => v !== undefined)
                      .map(([label, v]) => (
                        <div
                          key={String(label)}
                          className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3"
                        >
                          <div className="text-[11px] text-[var(--text-muted)] uppercase">{label}</div>
                          <div className="text-[var(--text-primary)] font-semibold mt-0.5">{String(v)}</div>
                        </div>
                      ))}
                  </div>
                </div>
              ))
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}
