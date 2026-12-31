import { NextResponse } from 'next/server';
import { fetchEpssHistory } from '@/lib/services/epssService';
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
    const history = await fetchEpssHistory(cveId);
    if (!history) {
      return NextResponse.json({
        cve: cveId,
        available: false,
        message: 'Historical EPSS data unavailable from FIRST for this CVE.',
        points: [],
      });
    }
    return NextResponse.json({
      available: true,
      ...history,
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to fetch EPSS history';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
