import { NextResponse } from 'next/server';
import { fetchCweDetails } from '@/lib/services/cweService';
import { normalizeCweId } from '@/lib/utils';

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const normalized = normalizeCweId(id);
  if (!/^CWE-\d+$/i.test(normalized)) {
    return NextResponse.json(
      { error: `Invalid CWE ID format: "${id}". Expected format: CWE-22 or 22.` },
      { status: 400 }
    );
  }

  try {
    const details = await fetchCweDetails(normalized);
    return NextResponse.json(details);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to fetch CWE details';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
