'use client';

import React from 'react';
import { Crosshair, FileBarChart2, Globe, History, Moon, ShieldCheck, Sun } from 'lucide-react';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/primitives';
import {
  useFrameworkSettings,
  type FrameworkSettings,
} from '@/components/settings/FrameworkSettingsProvider';
import { useTheme } from '@/components/theme/ThemeProvider';

function GlassSwitch({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: () => void;
  label: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={onChange}
      className={`relative inline-flex h-8 w-14 shrink-0 items-center rounded-full border transition-colors cursor-pointer ${
        checked
          ? 'bg-[var(--btn-primary-bg)] border-transparent'
          : 'bg-[var(--bg-elevated)] border-[var(--border-strong)]'
      }`}
    >
      <span
        className={`inline-block h-6 w-6 transform rounded-full transition-transform ${
          checked
            ? 'translate-x-7 bg-[var(--btn-primary-text)]'
            : 'translate-x-1 bg-[var(--text-muted)]'
        }`}
      />
    </button>
  );
}

const FRAMEWORK_OPTIONS: Array<{
  key: keyof FrameworkSettings;
  title: string;
  tag: string;
  description: string;
  howItWorks: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    key: 'owasp',
    title: 'OWASP Top 10 Mapping',
    tag: 'Web App Risks',
    description:
      'Translates technical weakness codes into simple web risk categories (like Broken Access Control or Injection).',
    howItWorks: 'Mapped automatically from official NVD CWE IDs.',
    icon: Globe,
  },
  {
    key: 'mitreAttack',
    title: 'MITRE ATT&CK Mapping',
    tag: 'Attacker Tactics',
    description:
      'Shows how attackers commonly use the vulnerability (tactics & techniques like T1190) and how defenders can spot it.',
    howItWorks: 'Mapped from CWE & CVSS network exposure signals.',
    icon: Crosshair,
  },
  {
    key: 'iso27001',
    title: 'ISO/IEC 27001:2022 Alignment',
    tag: 'Audit & Compliance',
    description:
      'Shows which ISO 27001 Annex A controls apply (such as Annex A.8.8 Technical Vulnerabilities) for compliance and reports.',
    howItWorks: 'Audit control guidance only — never mixed into CVSS or EPSS scores.',
    icon: ShieldCheck,
  },
];

export default function SettingsPage() {
  const { settings, toggleSetting } = useFrameworkSettings();
  const { theme, toggleTheme } = useTheme();

  return (
    <div className="space-y-7 max-w-4xl">
      <div>
        <h1 className="text-3xl sm:text-4xl font-bold tracking-tight font-heading text-[var(--text-primary)]">
          Settings
        </h1>
        <p className="text-base text-[var(--text-muted)] mt-1.5">
          Turn optional security framework mappings ON or OFF to keep vulnerability pages as simple or detailed as you need.
        </p>
      </div>

      {/* Framework Mapping Toggles */}
      <Card>
        <CardHeader>
          <CardTitle>Optional Security Framework Mappings</CardTitle>
          <CardDescription>
            Choose which extra frameworks appear on vulnerability detail pages. Changes apply immediately and are saved automatically.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {FRAMEWORK_OPTIONS.map((item) => {
            const Icon = item.icon;
            const enabled = settings[item.key];
            return (
              <div
                key={item.key}
                className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5"
              >
                <div className="flex items-start gap-4">
                  <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] shrink-0">
                    <Icon className="h-5 w-5" />
                  </div>
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-base font-bold font-heading text-[var(--text-primary)]">
                        {item.title}
                      </span>
                      <span className="rounded-full border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-0.5 text-xs font-medium text-[var(--text-muted)]">
                        {item.tag}
                      </span>
                    </div>
                    <p className="text-[15px] text-[var(--text-secondary)] leading-relaxed">
                      {item.description}
                    </p>
                    <p className="text-xs text-[var(--text-muted)]">{item.howItWorks}</p>
                  </div>
                </div>

                <div className="flex items-center gap-3 self-end sm:self-center shrink-0">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    {enabled ? 'ON' : 'OFF'}
                  </span>
                  <GlassSwitch
                    checked={enabled}
                    onChange={() => toggleSetting(item.key)}
                    label={`Toggle ${item.title}`}
                  />
                </div>
              </div>
            );
          })}
        </CardContent>
      </Card>

      {/* Sidebar Menu Visibility */}
      <Card>
        <CardHeader>
          <CardTitle>Sidebar Menu Visibility</CardTitle>
          <CardDescription>
            Show or hide optional pages in the left sidebar menu. Hidden pages can still be re-enabled anytime here.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {[
            {
              key: 'showHistory' as const,
              title: 'History',
              description: 'Show past vulnerability scans saved in your browser.',
              icon: History,
            },
            {
              key: 'showReports' as const,
              title: 'Reports',
              description: 'Show the CSV & PDF report export page in the sidebar.',
              icon: FileBarChart2,
            },
          ].map((item) => {
            const Icon = item.icon;
            const enabled = settings[item.key];
            return (
              <div
                key={item.key}
                className="flex items-center justify-between gap-4 rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5"
              >
                <div className="flex items-center gap-4">
                  <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)] shrink-0">
                    <Icon className="h-5 w-5" />
                  </div>
                  <div>
                    <div className="text-base font-bold font-heading text-[var(--text-primary)]">
                      {item.title}
                    </div>
                    <div className="text-sm text-[var(--text-muted)]">{item.description}</div>
                  </div>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="text-xs font-semibold uppercase tracking-wider text-[var(--text-muted)]">
                    {enabled ? 'Shown' : 'Hidden'}
                  </span>
                  <GlassSwitch
                    checked={enabled}
                    onChange={() => toggleSetting(item.key)}
                    label={`Toggle ${item.title} in sidebar`}
                  />
                </div>
              </div>
            );
          })}
        </CardContent>
      </Card>

      {/* Appearance Toggle */}
      <Card>
        <CardHeader>
          <CardTitle>Appearance</CardTitle>
          <CardDescription>Switch between pure black Dark Mode and pure white Light Mode.</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex items-center justify-between rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-5">
            <div className="flex items-center gap-4">
              <div className="flex h-11 w-11 items-center justify-center rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] text-[var(--text-primary)]">
                {theme === 'dark' ? <Moon className="h-5 w-5" /> : <Sun className="h-5 w-5" />}
              </div>
              <div>
                <div className="text-base font-bold font-heading text-[var(--text-primary)]">
                  {theme === 'dark' ? 'Dark Mode' : 'Light Mode'}
                </div>
                <div className="text-sm text-[var(--text-muted)]">
                  Frosted glass interface in pure black and white
                </div>
              </div>
            </div>
            <GlassSwitch
              checked={theme === 'dark'}
              onChange={toggleTheme}
              label="Toggle dark mode"
            />
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
