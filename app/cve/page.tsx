'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ArrowRight, Search, ShieldAlert } from 'lucide-react';
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
} from '@/components/ui/primitives';
import { isCveId, normalizeCveId } from '@/lib/utils';

const FEATURED_CVES = [
  { id: 'CVE-2021-41773', label: 'Apache HTTP Server 2.4.49 Path Traversal / Remote Code Execution' },
  { id: 'CVE-2021-44228', label: 'Apache Log4j2 Remote Code Execution (Log4Shell)' },
  { id: 'CVE-2023-44487', label: 'HTTP/2 Rapid Reset Denial of Service Attack' },
  { id: 'CVE-2024-3094', label: 'XZ Utils Supply Chain Backdoor' },
  { id: 'CVE-2022-22965', label: 'Spring Framework Remote Code Execution (Spring4Shell)' },
  { id: 'CVE-2021-42013', label: 'Apache HTTP Server 2.4.49/2.4.50 Path Traversal Bypass' },
];

export default function CveExplorerPage() {
  const router = useRouter();
  const [cveInput, setCveInput] = useState('');
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = normalizeCveId(cveInput);
    if (!isCveId(cleaned)) {
      setError('Enter a valid CVE identifier such as CVE-2021-41773.');
      return;
    }
    setError(null);
    router.push(`/cve/${cleaned}`);
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-3xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
          CVE Explorer
        </h1>
        <p className="text-base text-[var(--text-muted)] mt-1">
          Look up any official CVE record to see its plain-English impact, severity, attack likelihood, and fix steps.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Direct CVE Lookup</CardTitle>
          <CardDescription>Format: CVE-YYYY-NNNN (example: CVE-2021-41773)</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
            <div className="relative flex-1">
              <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-[var(--text-muted)]" />
              <Input
                value={cveInput}
                onChange={(e) => setCveInput(e.target.value)}
                placeholder="CVE-2021-41773"
                className="pl-10 font-mono"
              />
            </div>
            <Button type="submit">
              Inspect Vulnerability
              <ArrowRight className="h-4 w-4" />
            </Button>
          </form>
          {error && <p className="text-sm text-rose-500 mt-2">{error}</p>}
        </CardContent>
      </Card>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {FEATURED_CVES.map((item) => (
          <Link key={item.id} href={`/cve/${item.id}`}>
            <Card className="h-full hover:border-[var(--text-primary)] transition-colors">
              <CardContent className="p-5 flex items-start gap-3">
                <ShieldAlert className="h-5 w-5 text-[var(--text-primary)] mt-0.5 shrink-0" />
                <div className="space-y-1.5">
                  <div className="text-base font-semibold text-[var(--text-primary)] leading-snug">
                    {item.label}
                  </div>
                  <span className="inline-block font-mono text-xs rounded border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-0.5 text-[var(--text-muted)]">
                    {item.id}
                  </span>
                </div>
              </CardContent>
            </Card>
          </Link>
        ))}
      </div>
    </div>
  );
}
