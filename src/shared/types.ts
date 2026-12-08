export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ThreatCategory =
  | 'phishing'
  | 'malicious_link'
  | 'suspicious_redirect'
  | 'cookie_security'
  | 'session_theft'
  | 'credential_harvesting'
  | 'malicious_domain';

export type ProtectionAction =
  | 'allowed'
  | 'warned'
  | 'blocked'
  | 'overridden_once'
  | 'monitored';

export interface DetectionSignal {
  ruleId: string;
  category: ThreatCategory;
  weight: number;
  reason: string;
  detail?: string;
  timestamp: number;
  dedupeKey: string;
  highConfidenceBlock?: boolean;
}

export interface RiskAssessment {
  score: number;
  level: RiskLevel;
  signals: DetectionSignal[];
  explanation: string[];
  recommendedAction: string;
  autoBlock: boolean;
  shouldWarn: boolean;
}

export interface SecurityEvent {
  id: string;
  timestamp: number;
  hostname: string;
  sanitizedUrl: string;
  category: ThreatCategory;
  riskScore: number;
  riskLevel: RiskLevel;
  reason: string;
  signals: DetectionSignal[];
  recommendedAction: string;
  actionTaken: ProtectionAction;
  tabId?: number;
}

export interface BrandDefinition {
  id: string;
  name: string;
  officialDomains: string[];
  keywords: string[];
  loginKeywords: string[];
}

export interface UrlAnalysisResult {
  valid: boolean;
  sanitizedUrl: string;
  hostname: string;
  registrableDomain: string;
  protocol: string;
  isRestricted: boolean;
  isIpAddress: boolean;
  isShortener: boolean;
  hasPunycodeOrHomoglyph: boolean;
  hasExcessiveSubdomains: boolean;
  hasObfuscatedEncoding: boolean;
  hasSuspiciousRedirectParam: boolean;
  suspiciousRedirectTarget?: string;
  impersonatedBrand?: {
    brand: string;
    similarityScore: number;
    technique: string;
  };
  knownMaliciousMatch?: {
    source: string;
    category: ThreatCategory;
    reason: string;
  };
  signals: DetectionSignal[];
}

export interface FormAnalysisSummary {
  totalForms: number;
  passwordFieldCount: number;
  externalActionTargets: string[];
  insecureHttpAction: boolean;
  hiddenOrMisleadingLinks: number;
  suspiciousBrandMentions: string[];
}

export interface PhishingAnalysisResult {
  impersonatedBrand?: string;
  confidence: 'none' | 'low' | 'medium' | 'high';
  signals: DetectionSignal[];
  formSummary: FormAnalysisSummary;
}

export interface RedirectHop {
  sanitizedUrl: string;
  hostname: string;
  statusCode?: number;
  timestamp: number;
}

export interface RedirectAnalysisResult {
  tabId: number;
  hops: RedirectHop[];
  hopCount: number;
  crossDomainCount: number;
  hasShortener: boolean;
  hasOpenRedirectPattern: boolean;
  suspiciousReasons: string[];
  signals: DetectionSignal[];
}

export interface CookieAuditFinding {
  name: string;
  domain: string;
  path: string;
  httpOnly: boolean;
  secure: boolean;
  sameSite: 'Strict' | 'Lax' | 'None' | 'Unspecified';
  expires?: string;
  hasAuthLikeName: boolean;
  overbroadScope: boolean;
  warnings: string[];
  explanations: Record<string, string>;
  signals: DetectionSignal[];
}

export interface SessionBehaviorSignal {
  type:
    | 'cookie_read'
    | 'cookie_like_exfiltration'
    | 'dynamic_script_injection'
    | 'suspicious_beacon_or_xhr'
    | 'correlated_theft_indicator';
  targetHost?: string;
  detail: string;
  timestamp: number;
}

export interface PageSecurityReport {
  tabId?: number;
  hostname: string;
  sanitizedUrl: string;
  isHttps: boolean;
  timestamp: number;
  assessment: RiskAssessment;
  urlAnalysis?: UrlAnalysisResult;
  phishingAnalysis?: PhishingAnalysisResult;
  redirectAnalysis?: RedirectAnalysisResult;
  cookieFindings: CookieAuditFinding[];
  sessionSignals: SessionBehaviorSignal[];
  formAnalysis?: FormAnalysisSummary;
}

export interface PermissionStatus {
  hostPermissionsGranted: boolean;
  cookiesPermissionGranted: boolean;
  notificationsGranted: boolean;
  declarativeNetRequestReady: boolean;
}

export interface DashboardMetrics {
  websitesMonitored: number;
  threatsDetected: number;
  threatsBlocked: number;
  suspiciousEvents: number;
  protectionActive: boolean;
  pausedUntil: number | null;
}

export interface SessionGuardSettings {
  globalProtection: boolean;
  pauseUntil: number | null;
  modules: {
    linkProtection: boolean;
    phishingDetection: boolean;
    redirectAnalysis: boolean;
    cookieAuditing: boolean;
    sessionTheftMonitoring: boolean;
    notifications: boolean;
    mainWorldHook: boolean;
  };
  thresholds: {
    warn: number;
    high: number;
    critical: number;
  };
  enabledRules: Record<string, boolean>;
  ruleWeights: Record<string, number>;
  allowlist: string[];
  blocklist: string[];
  falsePositives: Array<{
    hostname: string;
    reportedAt: number;
    reason?: string;
  }>;
  threatIntel: {
    externalProviderEnabled: boolean;
    providerType: 'none' | 'google_safe_browsing';
    apiKey: string;
    cacheTtlMinutes: number;
  };
  privacy: {
    eventRetentionDays: number;
    maxEvents: number;
    redactQueryParams: boolean;
    deepCookieAuditEnabled: boolean;
  };
}

export interface WarningPendingEntry {
  id: string;
  targetUrl: string;
  sanitizedTargetUrl: string;
  sourceUrl?: string;
  hostname: string;
  assessment: RiskAssessment;
  redirectChain?: RedirectHop[];
  createdAt: number;
}
