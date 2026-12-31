'use client';

import React, { createContext, useContext, useEffect, useState } from 'react';

export interface FrameworkSettings {
  owasp: boolean;
  mitreAttack: boolean;
  iso27001: boolean;
  showHistory: boolean;
  showReports: boolean;
}

interface FrameworkSettingsContextValue {
  settings: FrameworkSettings;
  toggleSetting: (key: keyof FrameworkSettings) => void;
  setSetting: (key: keyof FrameworkSettings, value: boolean) => void;
}

const DEFAULT_SETTINGS: FrameworkSettings = {
  owasp: true,
  mitreAttack: true,
  iso27001: true,
  showHistory: false,
  showReports: false,
};

const STORAGE_KEY = 'vulnintel_framework_settings_v1';

const FrameworkSettingsContext = createContext<FrameworkSettingsContextValue>({
  settings: DEFAULT_SETTINGS,
  toggleSetting: () => {},
  setSetting: () => {},
});

export function FrameworkSettingsProvider({ children }: { children: React.ReactNode }) {
  const [settings, setSettings] = useState<FrameworkSettings>(DEFAULT_SETTINGS);

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<FrameworkSettings>;
        setSettings({
          owasp: typeof parsed.owasp === 'boolean' ? parsed.owasp : true,
          mitreAttack: typeof parsed.mitreAttack === 'boolean' ? parsed.mitreAttack : true,
          iso27001: typeof parsed.iso27001 === 'boolean' ? parsed.iso27001 : true,
          showHistory: typeof parsed.showHistory === 'boolean' ? parsed.showHistory : false,
          showReports: typeof parsed.showReports === 'boolean' ? parsed.showReports : false,
        });
      }
    } catch {
      // Keep defaults
    }
  }, []);

  const persist = (next: FrameworkSettings) => {
    setSettings(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      // noop
    }
  };

  const toggleSetting = (key: keyof FrameworkSettings) => {
    persist({ ...settings, [key]: !settings[key] });
  };

  const setSetting = (key: keyof FrameworkSettings, value: boolean) => {
    persist({ ...settings, [key]: value });
  };

  return (
    <FrameworkSettingsContext.Provider value={{ settings, toggleSetting, setSetting }}>
      {children}
    </FrameworkSettingsContext.Provider>
  );
}

export function useFrameworkSettings() {
  return useContext(FrameworkSettingsContext);
}
