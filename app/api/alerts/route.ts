import { NextRequest, NextResponse } from 'next/server';
import { getLatestAlerts, type AlertsTab } from '@/lib/services/alertsService';

export async function GET(request: NextRequest) {
  const rawTab = (request.nextUrl.searchParams.get('tab') ?? 'kev').toLowerCase();
  const tab: AlertsTab =
    rawTab === 'recent' || rawTab === 'advisories' ? rawTab : 'kev';

  try {
    const data = await getLatestAlerts(tab);
    return NextResponse.json(data);
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Failed to fetch latest security alerts';
    return NextResponse.json({ error: message }, { status: 502 });
  }
}
