'use client';

import React from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { EpssHistoryPoint, VulnerabilitySummary } from '@/lib/types/vulnerability';
import { useTheme } from '@/components/theme/ThemeProvider';

const SEVERITY_ITEMS = [
  { key: 'critical', name: 'Critical', color: '#f43f5e' },
  { key: 'high', name: 'High', color: '#f97316' },
  { key: 'medium', name: 'Medium', color: '#f59e0b' },
  { key: 'low', name: 'Low', color: '#10b981' },
  { key: 'unknownSeverity', name: 'Not Rated', color: '#71717a' },
] as const;

export function SeverityDistributionChart({
  metrics,
}: {
  metrics: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    unknownSeverity: number;
  };
}) {
  const { theme } = useTheme();
  const labelColor = theme === 'dark' ? '#ffffff' : '#000000';

  const allData = SEVERITY_ITEMS.map((item) => ({
    name: item.name,
    value: metrics[item.key],
    color: item.color,
  }));

  const total = allData.reduce((sum, d) => sum + d.value, 0);
  const nonZero = allData.filter((d) => d.value > 0);

  if (total === 0) {
    return (
      <div className="h-72 flex items-center justify-center rounded-2xl border border-dashed border-[var(--border-strong)] text-sm text-[var(--text-muted)]">
        No severity data available yet.
      </div>
    );
  }

  return (
    <div className="flex flex-col sm:flex-row items-center gap-6 py-2">
      {/* Donut Chart with Center Total */}
      <div className="relative h-64 w-64 shrink-0">
        <ResponsiveContainer width="100%" height="100%">
          <PieChart>
            <Tooltip
              contentStyle={{
                backgroundColor: theme === 'dark' ? 'rgba(12,12,14,0.92)' : 'rgba(255,255,255,0.95)',
                border: `1px solid ${theme === 'dark' ? 'rgba(255,255,255,0.14)' : 'rgba(0,0,0,0.12)'}`,
                borderRadius: '14px',
                fontSize: '13px',
                color: labelColor,
                backdropFilter: 'blur(12px)',
              }}
              formatter={(value: unknown) => [`${value} issues`, 'Count']}
            />
            <Pie
              data={nonZero}
              dataKey="value"
              nameKey="name"
              cx="50%"
              cy="50%"
              innerRadius={70}
              outerRadius={104}
              paddingAngle={nonZero.length > 1 ? 4 : 0}
              cornerRadius={10}
              stroke="none"
            >
              {nonZero.map((entry) => (
                <Cell key={entry.name} fill={entry.color} />
              ))}
            </Pie>
          </PieChart>
        </ResponsiveContainer>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
          <div className="text-3xl font-bold font-heading text-[var(--text-primary)]">
            {total}
          </div>
          <div className="text-xs font-medium text-[var(--text-muted)]">Loaded Issues</div>
        </div>
      </div>

      {/* Clean Interactive Legend List */}
      <div className="flex-1 w-full space-y-2.5">
        {allData.map((entry) => {
          const pct = total > 0 ? Math.round((entry.value / total) * 100) : 0;
          return (
            <div
              key={entry.name}
              className="flex items-center justify-between rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-4 py-2.5"
            >
              <div className="flex items-center gap-3">
                <span
                  className="h-3 w-3 rounded-full shrink-0"
                  style={{ backgroundColor: entry.color }}
                />
                <span className="text-sm font-medium text-[var(--text-primary)]">
                  {entry.name}
                </span>
              </div>
              <div className="flex items-center gap-3">
                <span className="text-xs text-[var(--text-muted)]">{pct}%</span>
                <span className="text-sm font-bold font-heading text-[var(--text-primary)] min-w-[2ch] text-right">
                  {entry.value}
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function EpssDistributionChart({ items }: { items: VulnerabilitySummary[] }) {
  const { theme } = useTheme();
  const gridColor = theme === 'dark' ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.07)';
  const axisColor = theme === 'dark' ? '#9ca3af' : '#52525b';
  const labelColor = theme === 'dark' ? '#ffffff' : '#000000';

  const buckets = [
    { label: '<1%', count: 0, color: '#10b981' },
    { label: '1–10%', count: 0, color: theme === 'dark' ? '#a1a1aa' : '#52525b' },
    { label: '10–50%', count: 0, color: '#f59e0b' },
    { label: '50–90%', count: 0, color: '#f97316' },
    { label: '90%+', count: 0, color: '#f43f5e' },
    { label: 'No Data', count: 0, color: theme === 'dark' ? '#3f3f46' : '#a1a1aa' },
  ];

  for (const item of items) {
    if (!item.epss) {
      buckets[5].count += 1;
      continue;
    }
    const pct = item.epss.probabilityPercent;
    if (pct < 1) buckets[0].count += 1;
    else if (pct < 10) buckets[1].count += 1;
    else if (pct < 50) buckets[2].count += 1;
    else if (pct < 90) buckets[3].count += 1;
    else buckets[4].count += 1;
  }

  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={buckets} margin={{ top: 26, right: 16, left: -14, bottom: 4 }} barCategoryGap="24%">
          <CartesianGrid strokeDasharray="4 4" stroke={gridColor} vertical={false} />
          <XAxis
            dataKey="label"
            stroke={axisColor}
            fontSize={12}
            fontWeight={500}
            tickLine={false}
            axisLine={false}
          />
          <YAxis
            stroke={axisColor}
            fontSize={12}
            tickLine={false}
            axisLine={false}
            allowDecimals={false}
          />
          <Tooltip
            cursor={{ fill: theme === 'dark' ? 'rgba(255,255,255,0.04)' : 'rgba(0,0,0,0.04)' }}
            contentStyle={{
              backgroundColor: theme === 'dark' ? 'rgba(12,12,14,0.92)' : 'rgba(255,255,255,0.95)',
              border: `1px solid ${theme === 'dark' ? 'rgba(255,255,255,0.14)' : 'rgba(0,0,0,0.12)'}`,
              borderRadius: '14px',
              fontSize: '13px',
              color: labelColor,
              boxShadow: '0 10px 30px rgba(0,0,0,0.2)',
            }}
            formatter={(value: unknown) => [`${value} vulnerabilities`, 'Count']}
          />
          <Bar dataKey="count" radius={[12, 12, 4, 4]} maxBarSize={54}>
            {buckets.map((entry) => (
              <Cell key={entry.label} fill={entry.color} />
            ))}
            <LabelList
              dataKey="count"
              position="top"
              fill={labelColor}
              fontSize={13}
              fontWeight={600}
            />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export function EpssHistoryChart({ points }: { points: EpssHistoryPoint[] }) {
  const { theme } = useTheme();
  const gridColor = theme === 'dark' ? 'rgba(255,255,255,0.07)' : 'rgba(0,0,0,0.07)';
  const axisColor = theme === 'dark' ? '#9ca3af' : '#52525b';
  const strokeColor = theme === 'dark' ? '#ffffff' : '#000000';

  if (!points || points.length === 0) {
    return (
      <div className="h-64 flex items-center justify-center rounded-2xl border border-dashed border-[var(--border-strong)] text-sm text-[var(--text-muted)]">
        Historical EPSS time-series data unavailable from FIRST for this CVE.
      </div>
    );
  }

  const formatted = points.map((p) => ({
    ...p,
    shortDate: p.date.slice(5),
  }));

  const values = formatted.map((p) => p.probabilityPercent);
  const minVal = Math.min(...values);
  const maxVal = Math.max(...values);
  const spread = maxVal - minVal;
  const yMin = spread < 5 ? Math.max(0, Number((minVal - Math.max(0.5, spread * 0.5)).toFixed(2))) : 0;
  const yMax = Math.min(100, Number((maxVal + Math.max(0.5, spread * 0.25)).toFixed(2)));

  return (
    <div className="h-72 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={formatted} margin={{ top: 16, right: 20, left: 4, bottom: 4 }}>
          <defs>
            <linearGradient id="epssMonochrome" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={strokeColor} stopOpacity={0.32} />
              <stop offset="95%" stopColor={strokeColor} stopOpacity={0.01} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="4 4" stroke={gridColor} vertical={false} />
          <XAxis
            dataKey="shortDate"
            stroke={axisColor}
            fontSize={12}
            tickLine={false}
            axisLine={false}
            minTickGap={18}
          />
          <YAxis
            stroke={axisColor}
            fontSize={12}
            tickLine={false}
            axisLine={false}
            domain={[yMin, yMax]}
            tickFormatter={(v) => `${Number(v).toFixed(spread < 2 ? 2 : 1)}%`}
          />
          <Tooltip
            contentStyle={{
              backgroundColor: theme === 'dark' ? 'rgba(12,12,14,0.92)' : 'rgba(255,255,255,0.95)',
              border: `1px solid ${theme === 'dark' ? 'rgba(255,255,255,0.14)' : 'rgba(0,0,0,0.12)'}`,
              borderRadius: '14px',
              fontSize: '13px',
              color: strokeColor,
              boxShadow: '0 10px 30px rgba(0,0,0,0.2)',
            }}
            formatter={(value: unknown) => {
              const pct = Number(value);
              return [`${pct.toFixed(4)}% (Raw: ${(pct / 100).toFixed(5)})`, 'EPSS Score'];
            }}
            labelFormatter={(label) => `Date: ${label}`}
          />
          <Area
            type="monotone"
            dataKey="probabilityPercent"
            stroke={strokeColor}
            strokeWidth={2.5}
            dot={formatted.length <= 15 ? { r: 3.5, fill: strokeColor } : false}
            activeDot={{ r: 5.5, fill: strokeColor }}
            fillOpacity={1}
            fill="url(#epssMonochrome)"
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
