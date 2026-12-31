import React, { Suspense } from 'react';
import { CveDetailView } from '@/components/cve/CveDetailView';
import { Card, CardContent } from '@/components/ui/primitives';

async function CveDetailLoader({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { id } = await params;
  const sp = await searchParams;
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(sp)) {
    if (typeof value === 'string') qs.set(key, value);
  }
  return <CveDetailView cveId={id} queryString={qs.toString()} />;
}

export default function CveDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  return (
    <Suspense
      fallback={
        <Card>
          <CardContent className="p-8 text-sm text-zinc-400">
            Loading vulnerability details...
          </CardContent>
        </Card>
      }
    >
      <CveDetailLoader params={params} searchParams={searchParams} />
    </Suspense>
  );
}
