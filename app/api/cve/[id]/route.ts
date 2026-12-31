import { NextRequest, NextResponse } from 'next/server';
import { getVulnerabilityDetail } from '@/lib/services/vulnerabilityService';
import type { ExposureContext } from '@/lib/types/vulnerability';
import { isCveId } from '@/lib/utils';

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  if (!isCveId(id)) {
    return NextResponse.json(
      { error: `Invalid CVE ID format: "${id}". Expected format: CVE-YYYY-NNNN.` },
      { status: 400 }
    );
  }

  const sp = request.nextUrl.searchParams;
  const exposure = (sp.get('exposure') ?? 'unknown') as ExposureContext;
  const vendor = sp.get('vendor') ?? undefined;
  const product = sp.get('product') ?? undefined;
  const version = sp.get('version') ?? undefined;

  try {
    const detail = await getVulnerabilityDetail(id, {
      exposureContext: ['internet-facing', 'internal', 'isolated', 'unknown'].includes(exposure)
        ? exposure
        : 'unknown',
      target: version || product || vendor ? { vendor, product, version } : undefined,
    });

    if (!detail) {
      return NextResponse.json({ error: `CVE ${id.toUpperCase()} not found in NVD.` }, { status: 404 });
    }

    return NextResponse.json(detail);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to fetch CVE details';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
