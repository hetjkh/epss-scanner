import { NextResponse } from 'next/server';
import { fetchEpssForCve } from '@/lib/services/epssService';
import { isCveId, normalizeCveId } from '@/lib/utils';

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  if (!isCveId(id)) {
    return NextResponse.json({ error: `Invalid CVE ID format: "${id}".` }, { status: 400 });
  }

  const cveId = normalizeCveId(id);
  try {
    const epss = await fetchEpssForCve(cveId);
    if (!epss) {
      return NextResponse.json({
        cve: cveId,
        available: false,
        message: 'EPSS data unavailable from FIRST for this CVE.',
        data: null,
      });
    }
    return NextResponse.json({
      cve: cveId,
      available: true,
      data: epss,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to fetch EPSS score';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
