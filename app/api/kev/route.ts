import { NextRequest, NextResponse } from 'next/server';
import { queryKevCatalog } from '@/lib/services/kevService';

export async function GET(request: NextRequest) {
  const sp = request.nextUrl.searchParams;
  const search = sp.get('q') ?? undefined;
  const ransomware = sp.get('ransomware') ?? undefined;
  const limit = Number.parseInt(sp.get('limit') ?? '50', 10);
  const offset = Number.parseInt(sp.get('offset') ?? '0', 10);

  try {
    const data = await queryKevCatalog({
      search,
      ransomware,
      limit: Number.isNaN(limit) ? 50 : limit,
      offset: Number.isNaN(offset) ? 0 : offset,
    });
    return NextResponse.json(data);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to fetch CISA KEV catalog';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
