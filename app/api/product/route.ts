import { NextRequest, NextResponse } from 'next/server';
import { POPULAR_PRODUCTS, searchCpes } from '@/lib/services/cpeService';

export async function GET(request: NextRequest) {
  const sp = request.nextUrl.searchParams;
  const q = sp.get('q')?.trim() ?? '';
  const version = sp.get('version')?.trim() || undefined;

  if (!q) {
    return NextResponse.json({
      popular: POPULAR_PRODUCTS,
      message: 'Provide ?q=<product> and optional &version=<version> to resolve NVD CPE identifiers.',
    });
  }

  try {
    const result = await searchCpes(q, version, 20);
    return NextResponse.json(result);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to resolve product CPE';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
