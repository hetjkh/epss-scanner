'use client';

import type { SearchQueryResult, VulnerabilityDetail } from '@/lib/types/vulnerability';
import { escapeCsvCell } from '@/lib/utils';

export function exportSearchResultsToCsv(result: SearchQueryResult): void {
  const headers = [
    'CVE ID',
    'Priority',
    'CWE',
    'CVSS Version',
    'CVSS Score',
    'CVSS Severity',
    'CVSS Source',
    'CVSS Vector',
    'EPSS Score (0-1)',
    'EPSS Probability (%)',
    'EPSS Percentile (%)',
    'EPSS Date',
    'CISA KEV Status',
    'KEV Date Added',
    'KEV Due Date',
    'Version Match Status',
    'Published',
    'Last Modified',
    'Affected Ranges',
  ];

  const rows = result.items.map((item) => [
    item.id,
    item.priority.priority,
    item.cweIds.join('; ') || 'CWE not assigned',
    item.primaryCvss?.version ?? 'Unavailable',
    item.primaryCvss?.baseScore ?? 'Unavailable',
    item.primaryCvss?.severity ?? 'CVSS not available',
    item.primaryCvss?.source ?? 'Unavailable',
    item.primaryCvss?.vectorString ?? 'Unavailable',
    item.epss?.score ?? 'Unavailable',
    item.epss?.probabilityPercent ?? 'Unavailable',
    item.epss?.percentile ?? 'Unavailable',
    item.epss?.date ?? 'Unavailable',
    item.kev.statusLabel,
    item.kev.entry?.dateAdded ?? '',
    item.kev.entry?.dueDate ?? '',
    item.versionMatchStatus,
    item.published,
    item.lastModified,
    item.affectedVersionRanges.slice(0, 5).join(' | '),
  ]);

  const csv = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((r) => r.map(escapeCsvCell).join(',')),
  ].join('\n');

  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  const safeName = result.query.toLowerCase().replace(/[^a-z0-9-_]+/g, '-');
  link.href = url;
  link.download = `vulnintel-${safeName}-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function exportCveDetailToJson(detail: VulnerabilityDetail): void {
  const blob = new Blob([JSON.stringify(detail, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${detail.id}-assessment.json`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function triggerPdfPrint(): void {
  if (typeof window !== 'undefined') {
    window.print();
  }
}
