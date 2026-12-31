'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  AlertOctagon,
  ArrowLeft,
  BookOpen,
  Bug,
  Calendar,
  CheckCircle2,
  Crosshair,
  Download,
  ExternalLink,
  Gauge,
  Globe,
  Info,
  Loader2,
  Printer,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import type { VulnerabilityDetail } from '@/lib/types/vulnerability';
import { useFrameworkSettings } from '@/components/settings/FrameworkSettingsProvider';
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/primitives';
import { EpssHistoryChart } from '@/components/charts/RiskCharts';
import { exportCveDetailToJson, triggerPdfPrint } from '@/lib/client/export';
import {
  formatDate,
  formatPercent,
  priorityActionLabel,
  priorityBadgeClass,
  severityBadgeClass,
} from '@/lib/utils';

type DetailTab = 'overview' | 'scores' | 'technical';

function MiniGauge({
  percent,
  color,
  mainText,
  subText,
}: {
  percent: number;
  color: string;
  mainText: string;
  subText: string;
}) {
  const size = 104;
  const stroke = 9;
  const r = (size - stroke) / 2;
  const circ = 2 * Math.PI * r;
  const clamped = Math.min(100, Math.max(0, percent));
  const offset = circ - (clamped / 100) * circ;

  return (
    <div className="relative flex items-center justify-center shrink-0">
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke="var(--border-subtle)"
          strokeWidth={stroke}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeDasharray={circ}
          strokeDashoffset={offset}
          strokeLinecap="round"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
        <div className="text-lg font-bold font-heading text-[var(--text-primary)] leading-none">
          {mainText}
        </div>
        <div className="text-[11px] font-mono text-[var(--text-muted)] mt-1">{subText}</div>
      </div>
    </div>
  );
}

function severityStroke(sev?: string): string {
  switch ((sev ?? '').toUpperCase()) {
    case 'CRITICAL':
      return '#f43f5e';
    case 'HIGH':
      return '#f97316';
    case 'MEDIUM':
      return '#f59e0b';
    case 'LOW':
      return '#10b981';
    default:
      return '#71717a';
  }
}

export function CveDetailView({
  cveId,
  queryString,
}: {
  cveId: string;
  queryString?: string;
}) {
  const [detail, setDetail] = useState<VulnerabilityDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const { settings: frameworkSettings } = useFrameworkSettings();

  useEffect(() => {
    let active = true;
    async function load() {
      setLoading(true);
      setError(null);
      try {
        const url = `/api/cve/${encodeURIComponent(cveId)}${queryString ? `?${queryString}` : ''}`;
        const res = await fetch(url);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        if (active) setDetail(data as VulnerabilityDetail);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load vulnerability details.');
      } finally {
        if (active) setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, [cveId, queryString]);

  if (loading) {
    return (
      <Card>
        <CardContent className="p-16 flex flex-col items-center justify-center gap-3 text-center">
          <Loader2 className="h-9 w-9 animate-spin text-[var(--text-primary)]" />
          <div className="text-lg font-semibold text-[var(--text-primary)]">
            Loading live assessment for {cveId.toUpperCase()}...
          </div>
          <p className="text-base text-[var(--text-muted)]">
            Retrieving NVD, FIRST EPSS 30-day trend, CISA KEV status, and MITRE CWE guidance.
          </p>
        </CardContent>
      </Card>
    );
  }

  if (error || !detail) {
    return (
      <Card className="border-rose-500/40 bg-rose-500/10">
        <CardContent className="p-7 space-y-4">
          <div className="text-lg font-semibold text-rose-600 dark:text-rose-200">
            Unable to load {cveId.toUpperCase()}
          </div>
          <p className="text-base opacity-85">{error ?? 'Vulnerability not found.'}</p>
          <Link href="/">
            <Button variant="outline">
              <ArrowLeft className="h-4 w-4" />
              Back to Dashboard
            </Button>
          </Link>
        </CardContent>
      </Card>
    );
  }

  const techItems = [
    { num: 1, title: 'What is this vulnerability?', body: detail.technicalAnalysis.whatIsIt },
    { num: 2, title: 'What causes it?', body: detail.technicalAnalysis.whatCausesIt },
    { num: 3, title: 'How does it work internally?', body: detail.technicalAnalysis.howItWorksInternally },
    { num: 4, title: 'What happens in the backend?', body: detail.technicalAnalysis.whatHappensInBackend },
    { num: 5, title: 'How could an attacker exploit it?', body: detail.technicalAnalysis.howAttackerExploits },
    { num: 6, title: 'What permissions are required?', body: detail.technicalAnalysis.permissionsRequired },
    { num: 7, title: 'What systems or data could be affected?', body: detail.technicalAnalysis.affectedInformationOrSystems },
    { num: 8, title: 'What is the potential business impact?', body: detail.technicalAnalysis.potentialBusinessImpact },
  ];

  const primaryScore = detail.primaryCvss?.baseScore ?? null;
  const epssPct = detail.epss?.probabilityPercent ?? null;

  return (
    <div className="space-y-7">
      {/* Top Bar: Back + Export */}
      <div className="flex flex-wrap items-center justify-between gap-3 no-print">
        <Link
          href="/"
          className="inline-flex items-center gap-2 text-sm font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] transition-colors"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to Dashboard
        </Link>
        <div className="flex items-center gap-2.5">
          <Button variant="outline" size="sm" onClick={() => exportCveDetailToJson(detail)}>
            <Download className="h-4 w-4" />
            JSON
          </Button>
          <Button variant="secondary" size="sm" onClick={triggerPdfPrint}>
            <Printer className="h-4 w-4" />
            PDF Report
          </Button>
        </div>
      </div>

      {/* HERO CARD: Plain-English Name First + Subtle CVE ID */}
      <Card>
        <CardContent className="p-7 space-y-6">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="font-mono text-sm font-semibold rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3.5 py-1 text-[var(--text-primary)]">
                {detail.id}
              </span>
              <span className="inline-flex items-center gap-1.5 text-sm text-[var(--text-muted)]">
                <Calendar className="h-4 w-4" />
                Published {formatDate(detail.published)} · Updated {formatDate(detail.lastModified)}
              </span>
            </div>

            <h1 className="text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight font-heading text-[var(--text-primary)] leading-tight">
              {detail.title}
            </h1>
          </div>

          {/* 3 Visual Glass At-a-Glance Risk Tiles */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 pt-1">
            {/* 1. Severity Gauge */}
            <div className="rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 flex items-center gap-5">
              {detail.primaryCvss && primaryScore !== null ? (
                <MiniGauge
                  percent={primaryScore * 10}
                  color={severityStroke(detail.primaryCvss.severity)}
                  mainText={primaryScore.toFixed(1)}
                  subText="/ 10"
                />
              ) : (
                <div className="h-24 w-24 rounded-full border-2 border-dashed border-[var(--border-strong)] flex items-center justify-center text-xs text-[var(--text-muted)] shrink-0">
                  N/A
                </div>
              )}
              <div className="space-y-1.5 min-w-0">
                <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  Severity Score
                </div>
                <div>
                  <Badge className={severityBadgeClass(detail.primaryCvss?.severity)}>
                    {detail.primaryCvss?.severity ?? 'NOT RATED'}
                  </Badge>
                </div>
                <div className="text-sm text-[var(--text-muted)]">
                  {detail.primaryCvss
                    ? `CVSS v${detail.primaryCvss.version} · ${detail.primaryCvss.source}`
                    : 'Not scored by NVD yet'}
                </div>
              </div>
            </div>

            {/* 2. EPSS Attack Chance Gauge (Percentage + Raw) */}
            <div className="rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 flex items-center gap-5">
              {detail.epss && epssPct !== null ? (
                <MiniGauge
                  percent={epssPct}
                  color={epssPct >= 50 ? '#f43f5e' : epssPct >= 15 ? '#f97316' : 'var(--text-primary)'}
                  mainText={epssPct >= 10 ? `${epssPct.toFixed(1)}%` : `${epssPct.toFixed(2)}%`}
                  subText={`Raw ${detail.epss.score.toFixed(4)}`}
                />
              ) : (
                <div className="h-24 w-24 rounded-full border-2 border-dashed border-[var(--border-strong)] flex items-center justify-center text-xs text-[var(--text-muted)] shrink-0">
                  N/A
                </div>
              )}
              <div className="space-y-1.5 min-w-0">
                <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                  30-Day Attack Chance
                </div>
                <div className="text-xl font-bold font-heading text-[var(--text-primary)]">
                  {detail.epss ? formatPercent(detail.epss.probabilityPercent, 3) : 'Unavailable'}
                </div>
                <div className="text-sm text-[var(--text-muted)]">
                  {detail.epss
                    ? `Raw ${detail.epss.score.toFixed(5)} · ${detail.epss.percentile.toFixed(1)}th pct`
                    : 'Not scored by FIRST yet'}
                </div>
              </div>
            </div>

            {/* 3. Active Exploitation & Recommended Action */}
            <div className="rounded-3xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 flex flex-col justify-between gap-3">
              <div className="flex items-start justify-between gap-3">
                <div className="space-y-1.5">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    Recommended Action
                  </div>
                  <Badge className={`${priorityBadgeClass(detail.priority.priority)} text-sm px-3.5 py-1`}>
                    {priorityActionLabel(detail.priority.priority)}
                  </Badge>
                </div>
                <div
                  className={`flex h-11 w-11 items-center justify-center rounded-2xl border shrink-0 ${
                    detail.kev.listed
                      ? 'bg-rose-500/15 border-rose-500/35 text-rose-500'
                      : 'bg-[var(--bg-surface)] border-[var(--border-subtle)] text-[var(--text-muted)]'
                  }`}
                >
                  {detail.kev.listed ? (
                    <AlertOctagon className="h-5 w-5" />
                  ) : (
                    <ShieldCheck className="h-5 w-5" />
                  )}
                </div>
              </div>

              <div className="space-y-1 text-sm">
                <div className="font-semibold text-[var(--text-primary)]">
                  {detail.kev.listed ? 'Active attacks confirmed by CISA' : 'Not listed in CISA KEV'}
                </div>
                <div className="text-[var(--text-muted)]">
                  Target fix window: <strong className="text-[var(--text-primary)]">{detail.priority.recommendedSla}</strong>
                </div>
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {/* SLEEK GLASS SEGMENTED TABS */}
      <div className="flex flex-wrap items-center gap-2 rounded-3xl border border-[var(--border-subtle)] glass-surface p-2 no-print">
        {[
          { id: 'overview' as DetailTab, label: 'Overview & How to Fix', icon: Wrench },
          { id: 'scores' as DetailTab, label: 'Attack & Risk Scores', icon: Gauge },
          { id: 'technical' as DetailTab, label: 'Technical Deep Dive', icon: BookOpen },
        ].map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`flex-1 min-w-[180px] flex items-center justify-center gap-2.5 rounded-2xl px-5 py-3 text-[15px] font-semibold transition-all cursor-pointer ${
                active
                  ? 'bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)] shadow-sm'
                  : 'text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)]'
              }`}
            >
              <Icon className="h-4 w-4 shrink-0" />
              {tab.label}
            </button>
          );
        })}
      </div>

      {/* TAB 1: OVERVIEW & HOW TO FIX (Simple, Plain-English First) */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          <Card>
            <CardHeader>
              <CardTitle>What Happened (Plain Summary)</CardTitle>
              <CardDescription>Official vulnerability description from NVD ({detail.vulnStatus})</CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              <p className="text-base sm:text-[17px] leading-relaxed text-[var(--text-secondary)]">
                {detail.description}
              </p>

              <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4 text-sm flex items-start gap-3">
                <Info className="h-5 w-5 shrink-0 mt-0.5 text-[var(--text-primary)]" />
                <div>
                  <span className="font-semibold text-[var(--text-primary)]">
                    Version Check ({detail.versionMatchStatus.toUpperCase()}):{' '}
                  </span>
                  <span className="text-[var(--text-secondary)]">{detail.versionMatchReason}</span>
                </div>
              </div>
            </CardContent>
          </Card>

          {/* How to Fix Checklist */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2.5">
                <Wrench className="h-5 w-5" />
                How to Fix It
              </CardTitle>
              <CardDescription>Official remediation steps and patch guidance</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {detail.technicalAnalysis.officialRemediation.map((step, i) => (
                <div
                  key={i}
                  className="flex items-start gap-3.5 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4"
                >
                  <span className="flex h-7 w-7 items-center justify-center rounded-full bg-[var(--btn-primary-bg)] text-[var(--btn-primary-text)] text-xs font-bold shrink-0">
                    {i + 1}
                  </span>
                  <p className="text-[15px] leading-relaxed text-[var(--text-primary)]">{step}</p>
                </div>
              ))}
            </CardContent>
          </Card>

          {/* Affected vs Fixed Versions Side-by-Side */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card>
              <CardHeader>
                <CardTitle>Affected Versions</CardTitle>
                <CardDescription>Software ranges reported vulnerable in NVD</CardDescription>
              </CardHeader>
              <CardContent>
                <ul className="space-y-2 max-h-60 overflow-y-auto text-sm font-mono text-[var(--text-secondary)]">
                  {detail.technicalAnalysis.affectedVersions.slice(0, 20).map((v, i) => (
                    <li
                      key={i}
                      className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3.5 py-2"
                    >
                      {v}
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Fixed Versions</CardTitle>
                <CardDescription>Patched releases identified from NVD ranges</CardDescription>
              </CardHeader>
              <CardContent>
                <ul className="space-y-2 text-sm font-mono text-[var(--text-secondary)]">
                  {detail.technicalAnalysis.fixedVersions.slice(0, 15).map((v, i) => (
                    <li
                      key={i}
                      className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-3.5 py-2"
                    >
                      {v}
                    </li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          </div>

          {/* Transparent Priority Reasons */}
          <Card>
            <CardHeader>
              <CardTitle>Why It Received This Priority</CardTitle>
              <CardDescription>{detail.priority.policyVersion}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {detail.priority.reasons.map((reason, idx) => (
                <div key={idx} className="flex items-start gap-3 text-[15px] text-[var(--text-secondary)]">
                  <CheckCircle2 className="h-5 w-5 text-[var(--text-primary)] shrink-0 mt-0.5" />
                  <span>{reason}</span>
                </div>
              ))}
              <p className="text-xs text-[var(--text-muted)] pt-3 border-t border-[var(--border-subtle)]">
                {detail.priority.disclaimer}
              </p>
            </CardContent>
          </Card>

          {/* Optional Security Framework Mappings (controlled by Settings toggles) */}
          {detail.frameworks &&
            (frameworkSettings.owasp || frameworkSettings.mitreAttack || frameworkSettings.iso27001) && (
              <Card>
                <CardHeader className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
                  <div>
                    <CardTitle>Security Frameworks &amp; Compliance</CardTitle>
                    <CardDescription>
                      Simple context from enabled standards. Toggle any framework ON or OFF in Settings.
                    </CardDescription>
                  </div>
                  <Link
                    href="/settings"
                    className="inline-flex items-center gap-1.5 rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3.5 py-1.5 text-xs font-semibold text-[var(--text-primary)] hover:bg-[var(--bg-hover)] transition-colors no-print shrink-0"
                  >
                    <Settings className="h-3.5 w-3.5" />
                    Configure in Settings
                  </Link>
                </CardHeader>
                <CardContent className="space-y-4">
                  {/* OWASP Top 10 */}
                  {frameworkSettings.owasp && (
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 space-y-3">
                      <div className="flex items-center gap-2.5">
                        <Globe className="h-5 w-5 text-[var(--text-primary)]" />
                        <span className="text-base font-bold font-heading text-[var(--text-primary)]">
                          OWASP Top 10
                        </span>
                        <span className="text-xs text-[var(--text-muted)]">Web App Risk Category</span>
                      </div>
                      {detail.frameworks.owasp.length === 0 ? (
                        <p className="text-sm text-[var(--text-muted)]">
                          No direct OWASP Top 10 web category mapped for this CVE&apos;s CWE.
                        </p>
                      ) : (
                        <div className="space-y-2.5">
                          {detail.frameworks.owasp.map((item) => (
                            <div
                              key={item.code}
                              className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-2 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5"
                            >
                              <div className="space-y-1">
                                <div className="text-[15px] font-semibold text-[var(--text-primary)]">
                                  {item.code}: {item.name}
                                </div>
                                <p className="text-sm text-[var(--text-secondary)]">
                                  {item.plainSummary}
                                </p>
                                <div className="text-xs font-mono text-[var(--text-muted)]">
                                  Matched via {item.matchedCwes.join(', ')}
                                </div>
                              </div>
                              <a
                                href={item.officialUrl}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 text-xs font-semibold text-[var(--text-primary)] underline shrink-0"
                              >
                                OWASP
                                <ExternalLink className="h-3.5 w-3.5" />
                              </a>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* MITRE ATT&CK */}
                  {frameworkSettings.mitreAttack && (
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 space-y-3">
                      <div className="flex items-center gap-2.5">
                        <Crosshair className="h-5 w-5 text-[var(--text-primary)]" />
                        <span className="text-base font-bold font-heading text-[var(--text-primary)]">
                          MITRE ATT&amp;CK
                        </span>
                        <span className="text-xs text-[var(--text-muted)]">Attacker Tactics &amp; Detection</span>
                      </div>
                      {detail.frameworks.mitreAttack.length === 0 ? (
                        <p className="text-sm text-[var(--text-muted)]">
                          No specific MITRE ATT&amp;CK technique mapped from the available CWE/CVSS signals.
                        </p>
                      ) : (
                        <div className="space-y-2.5">
                          {detail.frameworks.mitreAttack.map((tech) => (
                            <div
                              key={tech.techniqueId}
                              className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5 space-y-1.5"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-mono text-xs font-bold rounded-full border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2.5 py-0.5 text-[var(--text-primary)]">
                                    {tech.techniqueId}
                                  </span>
                                  <span className="text-[15px] font-semibold text-[var(--text-primary)]">
                                    {tech.techniqueName}
                                  </span>
                                  <span className="text-xs text-[var(--text-muted)]">
                                    ({tech.tactic})
                                  </span>
                                </div>
                                <a
                                  href={tech.officialUrl}
                                  target="_blank"
                                  rel="noreferrer"
                                  className="inline-flex items-center gap-1 text-xs font-semibold text-[var(--text-primary)] underline"
                                >
                                  ATT&amp;CK
                                  <ExternalLink className="h-3.5 w-3.5" />
                                </a>
                              </div>
                              <p className="text-sm text-[var(--text-secondary)]">{tech.plainSummary}</p>
                              <p className="text-xs text-[var(--text-muted)]">
                                <strong className="text-[var(--text-primary)]">How to detect:</strong>{' '}
                                {tech.detectionTip} · {tech.mappingBasis}
                              </p>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* ISO/IEC 27001:2022 */}
                  {frameworkSettings.iso27001 && (
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 space-y-3">
                      <div className="flex items-center gap-2.5">
                        <ShieldCheck className="h-5 w-5 text-[var(--text-primary)]" />
                        <span className="text-base font-bold font-heading text-[var(--text-primary)]">
                          ISO/IEC 27001:2022
                        </span>
                        <span className="text-xs text-[var(--text-muted)]">Audit &amp; Compliance Controls</span>
                      </div>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        {detail.frameworks.iso27001.map((ctrl) => (
                          <div
                            key={ctrl.controlId}
                            className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5 space-y-1"
                          >
                            <div className="text-sm font-bold text-[var(--text-primary)]">
                              {ctrl.controlId} — {ctrl.title}
                            </div>
                            <p className="text-sm text-[var(--text-secondary)]">{ctrl.plainSummary}</p>
                            <div className="text-xs text-[var(--text-muted)]">{ctrl.reason}</div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  <p className="text-xs text-[var(--text-muted)]">{detail.frameworks.note}</p>
                </CardContent>
              </Card>
            )}
        </div>
      )}

      {/* TAB 2: ATTACK & RISK SCORES (Charts, CVSS, EPSS, KEV) */}
      {activeTab === 'scores' && (
        <div className="space-y-6">
          {/* 30-Day EPSS Trend Graph */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2.5">
                <Activity className="h-5 w-5" />
                30-Day Attack Likelihood Trend (FIRST EPSS)
              </CardTitle>
              <CardDescription>
                {detail.epss
                  ? `Probability: ${formatPercent(detail.epss.probabilityPercent, 3)} · Raw Score: ${detail.epss.score.toFixed(5)} · Percentile: ${detail.epss.percentile.toFixed(2)}th · Date: ${detail.epss.date}`
                  : 'EPSS data unavailable from FIRST for this CVE.'}
              </CardDescription>
            </CardHeader>
            <CardContent>
              <EpssHistoryChart points={detail.epssHistory?.points ?? []} />
            </CardContent>
          </Card>

          {/* CVSS Assessments */}
          <Card>
            <CardHeader>
              <CardTitle>CVSS Severity Breakdown</CardTitle>
              <CardDescription>
                Each official CVSS version and source is displayed separately (never averaged).
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              {detail.cvssAssessments.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-[var(--border-strong)] p-8 text-center text-base text-[var(--text-muted)]">
                  CVSS not available for this CVE from NVD.
                </div>
              ) : (
                detail.cvssAssessments.map((cvss, idx) => (
                  <div
                    key={`${cvss.version}-${cvss.source}-${idx}`}
                    className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 space-y-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <span className="text-lg font-bold font-heading text-[var(--text-primary)]">
                          CVSS v{cvss.version}
                        </span>
                        <Badge className={severityBadgeClass(cvss.severity)}>
                          {cvss.baseScore.toFixed(1)} / 10 · {cvss.severity}
                        </Badge>
                        <Badge className="bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-strong)]">
                          {cvss.type}
                        </Badge>
                      </div>
                      <span className="text-sm text-[var(--text-muted)]">Source: {cvss.source}</span>
                    </div>

                    <div className="h-2.5 w-full rounded-full bg-[var(--border-subtle)] overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${Math.min(100, Math.max(0, cvss.baseScore * 10))}%`,
                          backgroundColor: severityStroke(cvss.severity),
                        }}
                      />
                    </div>

                    <code className="block text-sm font-mono text-[var(--text-muted)] break-all">
                      {cvss.vectorString}
                    </code>

                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-sm">
                      {[
                        ['Attack Vector', cvss.attackVector ?? cvss.accessVector],
                        ['Attack Complexity', cvss.attackComplexity ?? cvss.accessComplexity],
                        ['Privileges Required', cvss.privilegesRequired ?? cvss.authentication],
                        ['User Interaction', cvss.userInteraction],
                        ['Scope', cvss.scope],
                        ['Confidentiality', cvss.confidentialityImpact ?? cvss.vulnerableSystemConfidentiality],
                        ['Integrity', cvss.integrityImpact ?? cvss.vulnerableSystemIntegrity],
                        ['Availability', cvss.availabilityImpact ?? cvss.vulnerableSystemAvailability],
                      ]
                        .filter(([, val]) => val !== undefined)
                        .map(([label, val]) => (
                          <div
                            key={String(label)}
                            className="rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] p-3.5"
                          >
                            <div className="text-xs text-[var(--text-muted)] uppercase">{label}</div>
                            <div className="text-base font-semibold text-[var(--text-primary)] mt-1">
                              {String(val)}
                            </div>
                          </div>
                        ))}
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          {/* CISA KEV Card */}
          <Card className={detail.kev.listed ? 'border-rose-500/50' : ''}>
            <CardHeader>
              <CardTitle className="flex items-center gap-2.5">
                {detail.kev.listed ? (
                  <ShieldAlert className="h-5 w-5 text-rose-500" />
                ) : (
                  <ShieldCheck className="h-5 w-5 text-[var(--text-muted)]" />
                )}
                CISA Active Exploitation Status (KEV)
              </CardTitle>
              <CardDescription>Official CISA Known Exploited Vulnerabilities Catalog</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4 text-base">
              {detail.kev.listed && detail.kev.entry ? (
                <>
                  <div className="rounded-2xl border border-rose-500/40 bg-rose-500/10 p-5 text-rose-700 dark:text-rose-200">
                    <div className="font-bold">Active Exploitation Confirmed by CISA</div>
                    <p className="mt-1 opacity-90">{detail.kev.note}</p>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                      <div className="text-xs text-[var(--text-muted)] uppercase">Date Added</div>
                      <div className="text-lg font-bold text-[var(--text-primary)] mt-1">
                        {detail.kev.entry.dateAdded}
                      </div>
                    </div>
                    <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                      <div className="text-xs text-[var(--text-muted)] uppercase">Remediation Due Date</div>
                      <div className="text-lg font-bold text-amber-600 dark:text-amber-300 mt-1">
                        {detail.kev.entry.dueDate}
                      </div>
                    </div>
                  </div>
                  <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-4">
                    <div className="text-xs text-[var(--text-muted)] uppercase">Required Action</div>
                    <p className="text-[var(--text-primary)] mt-1 leading-relaxed">
                      {detail.kev.entry.requiredAction}
                    </p>
                  </div>
                </>
              ) : (
                <div className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5">
                  <div className="font-semibold text-[var(--text-primary)]">{detail.kev.statusLabel}</div>
                  <p className="mt-1 text-[var(--text-muted)] leading-relaxed">{detail.kev.note}</p>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      )}

      {/* TAB 3: TECHNICAL DEEP DIVE & OFFICIAL REFERENCES */}
      {activeTab === 'technical' && (
        <div className="space-y-6">
          {/* Technical Q&A Grid */}
          <Card>
            <CardHeader>
              <CardTitle>Technical Breakdown</CardTitle>
              <CardDescription>
                Grounded strictly in NVD, FIRST, CISA KEV, and MITRE CWE records.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {techItems.map((section) => (
                  <div
                    key={section.num}
                    className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 space-y-2"
                  >
                    <div className="text-base font-bold font-heading text-[var(--text-primary)]">
                      {section.num}. {section.title}
                    </div>
                    <p className="text-[15px] text-[var(--text-secondary)] leading-relaxed">
                      {section.body}
                    </p>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>

          {/* MITRE CWE Weakness Details */}
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2.5">
                <Bug className="h-5 w-5" />
                Root Cause Category (MITRE CWE)
              </CardTitle>
              <CardDescription>Official MITRE Common Weakness Enumeration</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {detail.cwes.length === 0 ? (
                <div className="rounded-2xl border border-dashed border-[var(--border-strong)] p-6 text-base text-[var(--text-muted)]">
                  CWE not assigned in NVD for this vulnerability.
                </div>
              ) : (
                detail.cwes.map((cwe) => (
                  <div
                    key={cwe.id}
                    className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5 space-y-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="text-lg font-bold text-[var(--text-primary)]">
                        {cwe.name}{' '}
                        <span className="font-mono text-sm text-[var(--text-muted)] ml-1">
                          ({cwe.id})
                        </span>
                      </div>
                      <a
                        href={cwe.officialUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1.5 text-sm font-semibold text-[var(--text-primary)] underline"
                      >
                        MITRE CWE
                        <ExternalLink className="h-4 w-4" />
                      </a>
                    </div>
                    {cwe.description && (
                      <p className="text-[15px] text-[var(--text-secondary)] leading-relaxed">
                        {cwe.description}
                      </p>
                    )}
                    {cwe.preventionMethods.length > 0 && (
                      <ul className="space-y-1.5 list-disc list-inside text-sm text-[var(--text-muted)]">
                        {cwe.preventionMethods.map((m, i) => (
                          <li key={i}>{m}</li>
                        ))}
                      </ul>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          {/* Official References */}
          <Card>
            <CardHeader>
              <CardTitle>Official Advisories &amp; References ({detail.references.length})</CardTitle>
              <CardDescription>Verified external vendor advisories and patch links from NVD</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-3 max-h-96 overflow-y-auto pr-1">
                {detail.references.map((ref, i) => (
                  <div
                    key={`${ref.url}-${i}`}
                    className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-4 py-3"
                  >
                    <a
                      href={ref.url}
                      target="_blank"
                      rel="noreferrer"
                      className="text-sm font-medium text-[var(--text-primary)] hover:underline break-all inline-flex items-center gap-1.5"
                    >
                      {ref.url}
                      <ExternalLink className="h-3.5 w-3.5 shrink-0" />
                    </a>
                    {ref.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 shrink-0">
                        {ref.tags.map((tag) => (
                          <Badge
                            key={tag}
                            className="bg-[var(--bg-surface)] text-[var(--text-muted)] border-[var(--border-strong)] text-xs"
                          >
                            {tag}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
