import type {
  CvssAssessment,
  FrameworkMappings,
  Iso27001Control,
  MitreAttackMapping,
  OwaspMapping,
} from '@/lib/types/vulnerability';

interface OwaspRule {
  code: string;
  name: string;
  plainSummary: string;
  cwes: string[];
  officialUrl: string;
}

// Official OWASP Top 10 CWE mappings (kept clean and plain-English)
const OWASP_RULES: OwaspRule[] = [
  {
    code: 'A01',
    name: 'Broken Access Control',
    plainSummary: 'Users or attackers can access files, accounts, or actions they should not be allowed to reach.',
    cwes: ['CWE-22', 'CWE-23', 'CWE-35', 'CWE-59', 'CWE-200', 'CWE-201', 'CWE-219', 'CWE-264', 'CWE-275', 'CWE-276', 'CWE-284', 'CWE-285', 'CWE-352', 'CWE-359', 'CWE-425', 'CWE-639', 'CWE-862', 'CWE-863'],
    officialUrl: 'https://owasp.org/Top10/A01_2021-Broken_Access_Control/',
  },
  {
    code: 'A02',
    name: 'Cryptographic Failures',
    plainSummary: 'Weak encryption or missing data protection can expose passwords, tokens, or sensitive data.',
    cwes: ['CWE-261', 'CWE-296', 'CWE-310', 'CWE-319', 'CWE-321', 'CWE-322', 'CWE-326', 'CWE-327', 'CWE-328', 'CWE-329', 'CWE-330', 'CWE-338', 'CWE-757', 'CWE-759', 'CWE-760', 'CWE-916'],
    officialUrl: 'https://owasp.org/Top10/A02_2021-Cryptographic_Failures/',
  },
  {
    code: 'A03',
    name: 'Injection',
    plainSummary: 'Untrusted input is executed as code, database queries, or system commands.',
    cwes: ['CWE-20', 'CWE-74', 'CWE-75', 'CWE-77', 'CWE-78', 'CWE-79', 'CWE-80', 'CWE-83', 'CWE-87', 'CWE-88', 'CWE-89', 'CWE-90', 'CWE-91', 'CWE-93', 'CWE-94', 'CWE-95', 'CWE-96', 'CWE-97', 'CWE-98', 'CWE-116', 'CWE-138', 'CWE-611', 'CWE-917'],
    officialUrl: 'https://owasp.org/Top10/A03_2021-Injection/',
  },
  {
    code: 'A04',
    name: 'Insecure Design',
    plainSummary: 'A missing or flawed security control in the application design itself.',
    cwes: ['CWE-73', 'CWE-183', 'CWE-209', 'CWE-256', 'CWE-266', 'CWE-269', 'CWE-311', 'CWE-312', 'CWE-313', 'CWE-434', 'CWE-444', 'CWE-451', 'CWE-472', 'CWE-501', 'CWE-522', 'CWE-525', 'CWE-602', 'CWE-656', 'CWE-799', 'CWE-840'],
    officialUrl: 'https://owasp.org/Top10/A04_2021-Insecure_Design/',
  },
  {
    code: 'A05',
    name: 'Security Misconfiguration',
    plainSummary: 'Unsafe default settings, open services, or verbose error pages leave systems exposed.',
    cwes: ['CWE-2', 'CWE-11', 'CWE-13', 'CWE-15', 'CWE-16', 'CWE-260', 'CWE-315', 'CWE-520', 'CWE-526', 'CWE-537', 'CWE-541', 'CWE-547', 'CWE-614', 'CWE-756', 'CWE-776', 'CWE-942', 'CWE-1004'],
    officialUrl: 'https://owasp.org/Top10/A05_2021-Security_Misconfiguration/',
  },
  {
    code: 'A06',
    name: 'Vulnerable & Outdated Components',
    plainSummary: 'Running software libraries or server versions with known security flaws.',
    cwes: ['CWE-937', 'CWE-1035', 'CWE-1104'],
    officialUrl: 'https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/',
  },
  {
    code: 'A07',
    name: 'Identification & Authentication Failures',
    plainSummary: 'Weaknesses in login, session handling, or identity checks allow account takeover.',
    cwes: ['CWE-255', 'CWE-259', 'CWE-287', 'CWE-288', 'CWE-290', 'CWE-294', 'CWE-295', 'CWE-297', 'CWE-300', 'CWE-302', 'CWE-304', 'CWE-306', 'CWE-307', 'CWE-346', 'CWE-384', 'CWE-521', 'CWE-613', 'CWE-620', 'CWE-640', 'CWE-798'],
    officialUrl: 'https://owasp.org/Top10/A07_2021-Identification_and_Authentication_Failures/',
  },
  {
    code: 'A08',
    name: 'Software & Data Integrity Failures',
    plainSummary: 'Code, updates, or serialized data are accepted without verifying they are trustworthy.',
    cwes: ['CWE-345', 'CWE-353', 'CWE-426', 'CWE-494', 'CWE-502', 'CWE-565', 'CWE-784', 'CWE-829', 'CWE-830', 'CWE-915'],
    officialUrl: 'https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/',
  },
  {
    code: 'A09',
    name: 'Security Logging & Monitoring Failures',
    plainSummary: 'Insufficient logging or alerting prevents teams from spotting an attack in time.',
    cwes: ['CWE-117', 'CWE-223', 'CWE-532', 'CWE-778'],
    officialUrl: 'https://owasp.org/Top10/A09_2021-Security_Logging_and_Monitoring_Failures/',
  },
  {
    code: 'A10',
    name: 'Server-Side Request Forgery (SSRF)',
    plainSummary: 'Attackers trick the server into making requests to internal networks or cloud metadata.',
    cwes: ['CWE-918'],
    officialUrl: 'https://owasp.org/Top10/A10_2021-Server-Side_Request_Forgery_%28SSRF%29/',
  },
];

interface AttackRule {
  techniqueId: string;
  techniqueName: string;
  tactic: string;
  plainSummary: string;
  detectionTip: string;
  cwes: string[];
  officialUrl: string;
}

const MITRE_ATTACK_CWE_RULES: AttackRule[] = [
  {
    techniqueId: 'T1190',
    techniqueName: 'Exploit Public-Facing Application',
    tactic: 'Initial Access',
    plainSummary: 'Attackers exploit a bug in an internet-facing server or web app to gain initial access.',
    detectionTip: 'Monitor WAF/reverse-proxy logs for unusual paths, traversal patterns, or error spikes.',
    cwes: ['CWE-20', 'CWE-22', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-94', 'CWE-434', 'CWE-502', 'CWE-611', 'CWE-917', 'CWE-918'],
    officialUrl: 'https://attack.mitre.org/techniques/T1190/',
  },
  {
    techniqueId: 'T1059',
    techniqueName: 'Command and Scripting Interpreter',
    tactic: 'Execution',
    plainSummary: 'Attackers run unauthorized OS commands or scripts through the vulnerable application.',
    detectionTip: 'Alert on web server processes spawning shells (sh, bash, cmd, powershell) or unexpected child processes.',
    cwes: ['CWE-77', 'CWE-78', 'CWE-94', 'CWE-95', 'CWE-502', 'CWE-917'],
    officialUrl: 'https://attack.mitre.org/techniques/T1059/',
  },
  {
    techniqueId: 'T1068',
    techniqueName: 'Exploitation for Privilege Escalation',
    tactic: 'Privilege Escalation',
    plainSummary: 'Attackers leverage memory or permission flaws to gain higher admin or system rights.',
    detectionTip: 'Watch for unexpected privilege changes, crash dumps, or abnormal kernel/service process behavior.',
    cwes: ['CWE-119', 'CWE-120', 'CWE-122', 'CWE-125', 'CWE-269', 'CWE-284', 'CWE-285', 'CWE-362', 'CWE-367', 'CWE-416', 'CWE-787', 'CWE-862', 'CWE-863'],
    officialUrl: 'https://attack.mitre.org/techniques/T1068/',
  },
  {
    techniqueId: 'T1078',
    techniqueName: 'Valid Accounts / Authentication Bypass',
    tactic: 'Defense Evasion / Initial Access',
    plainSummary: 'Attackers bypass login checks or abuse weak credentials to act as a legitimate user.',
    detectionTip: 'Audit failed-then-succeeded logins, anomalous session tokens, and privilege elevation logs.',
    cwes: ['CWE-287', 'CWE-288', 'CWE-290', 'CWE-294', 'CWE-306', 'CWE-384', 'CWE-798'],
    officialUrl: 'https://attack.mitre.org/techniques/T1078/',
  },
  {
    techniqueId: 'T1005',
    techniqueName: 'Data from Local System',
    tactic: 'Collection',
    plainSummary: 'Attackers read sensitive local files, configuration secrets, or memory contents.',
    detectionTip: 'Monitor file access outside web roots (e.g. /etc/passwd, .env, keys) and unusual outbound data volume.',
    cwes: ['CWE-22', 'CWE-23', 'CWE-125', 'CWE-200', 'CWE-611'],
    officialUrl: 'https://attack.mitre.org/techniques/T1005/',
  },
  {
    techniqueId: 'T1499',
    techniqueName: 'Endpoint Denial of Service',
    tactic: 'Impact',
    plainSummary: 'Attackers exhaust CPU, memory, or connections to crash or slow down the service.',
    detectionTip: 'Track sudden CPU/memory spikes, connection floods, and abnormal HTTP/2 or parser error rates.',
    cwes: ['CWE-400', 'CWE-401', 'CWE-476', 'CWE-674', 'CWE-770', 'CWE-835'],
    officialUrl: 'https://attack.mitre.org/techniques/T1499/',
  },
];

export function buildFrameworkMappings(params: {
  cweIds: string[];
  primaryCvss: CvssAssessment | null;
}): FrameworkMappings {
  const normalizedCwes = Array.from(new Set(params.cweIds.map((c) => c.toUpperCase())));

  // 1. OWASP Top 10 via official CWE mapping
  const owasp: OwaspMapping[] = [];
  for (const rule of OWASP_RULES) {
    const matched = normalizedCwes.filter((c) => rule.cwes.includes(c));
    if (matched.length > 0) {
      owasp.push({
        code: rule.code,
        name: rule.name,
        plainSummary: rule.plainSummary,
        matchedCwes: matched,
        officialUrl: rule.officialUrl,
      });
    }
  }

  // 2. MITRE ATT&CK via CWE mapping (and Network attack vector for T1190 if no CWE matched)
  const mitreAttack: MitreAttackMapping[] = [];
  const seenTech = new Set<string>();

  for (const rule of MITRE_ATTACK_CWE_RULES) {
    const matched = normalizedCwes.filter((c) => rule.cwes.includes(c));
    if (matched.length > 0 && !seenTech.has(rule.techniqueId)) {
      seenTech.add(rule.techniqueId);
      mitreAttack.push({
        techniqueId: rule.techniqueId,
        techniqueName: rule.techniqueName,
        tactic: rule.tactic,
        plainSummary: rule.plainSummary,
        detectionTip: rule.detectionTip,
        mappingBasis: `Mapped via ${matched.join(', ')}`,
        officialUrl: rule.officialUrl,
      });
    }
  }

  if (
    mitreAttack.length === 0 &&
    params.primaryCvss &&
    (params.primaryCvss.attackVector === 'NETWORK' || params.primaryCvss.accessVector === 'NETWORK')
  ) {
    const t1190 = MITRE_ATTACK_CWE_RULES[0];
    mitreAttack.push({
      techniqueId: t1190.techniqueId,
      techniqueName: t1190.techniqueName,
      tactic: t1190.tactic,
      plainSummary: t1190.plainSummary,
      detectionTip: t1190.detectionTip,
      mappingBasis: 'Mapped via CVSS Network Attack Vector',
      officialUrl: t1190.officialUrl,
    });
  }

  // 3. ISO/IEC 27001:2022 Annex A Control Alignment (Governance / Audit Guidance)
  const iso27001: Iso27001Control[] = [
    {
      controlId: 'Annex A.8.8',
      title: 'Management of Technical Vulnerabilities',
      plainSummary: 'Organizations must track known software vulnerabilities, evaluate exposure, and apply patches in time.',
      reason: 'Applies to all tracked CVEs and remediation workflows.',
    },
  ];

  const hasAccessOrAuth = normalizedCwes.some((c) =>
    ['CWE-22', 'CWE-284', 'CWE-285', 'CWE-287', 'CWE-306', 'CWE-639', 'CWE-862', 'CWE-863'].includes(c)
  );
  if (hasAccessOrAuth) {
    iso27001.push({
      controlId: 'Annex A.8.3 / A.8.5',
      title: 'Information Access Restriction & Secure Authentication',
      plainSummary: 'Verify that access controls and login checks enforce least privilege.',
      reason: 'Triggered by access-control or authentication weakness (CWE).',
    });
  }

  const hasCrypto = normalizedCwes.some((c) =>
    ['CWE-295', 'CWE-310', 'CWE-319', 'CWE-326', 'CWE-327', 'CWE-328', 'CWE-330'].includes(c)
  );
  if (hasCrypto) {
    iso27001.push({
      controlId: 'Annex A.8.24',
      title: 'Use of Cryptography',
      plainSummary: 'Ensure strong encryption algorithms and proper key/certificate handling.',
      reason: 'Triggered by cryptographic weakness (CWE).',
    });
  }

  const hasCodeFlaw = normalizedCwes.some((c) =>
    ['CWE-20', 'CWE-78', 'CWE-79', 'CWE-89', 'CWE-94', 'CWE-119', 'CWE-416', 'CWE-502', 'CWE-787'].includes(c)
  );
  if (hasCodeFlaw) {
    iso27001.push({
      controlId: 'Annex A.8.28',
      title: 'Secure Coding',
      plainSummary: 'Apply input validation, memory safety, and secure development practices.',
      reason: 'Triggered by code-level injection or memory weakness (CWE).',
    });
  }

  return {
    owasp,
    mitreAttack: mitreAttack.slice(0, 3),
    iso27001,
    note: 'Framework mappings provide categorization, detection, and audit guidance. They are kept completely separate from official CVSS and EPSS scores.',
  };
}
