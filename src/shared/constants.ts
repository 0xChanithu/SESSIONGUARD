import type { BrandDefinition, SessionGuardSettings, ThreatCategory } from './types';

export const TRUSTED_BRANDS: BrandDefinition[] = [
  {
    id: 'instagram',
    name: 'Instagram',
    officialDomains: ['instagram.com', 'cdninstagram.com'],
    keywords: ['instagram', 'instagrarn', 'ig-login', 'insta-verify'],
    loginKeywords: ['log in to instagram', 'instagram'],
  },
  {
    id: 'google',
    name: 'Google',
    officialDomains: ['google.com', 'accounts.google.com', 'mail.google.com', 'gmail.com', 'youtube.com', 'googleapis.com'],
    keywords: ['google', 'g00gle', 'gmail', 'google-security', 'google-verify'],
    loginKeywords: ['sign in with google', 'google account', 'gmail'],
  },
  {
    id: 'discord',
    name: 'Discord',
    officialDomains: ['discord.com', 'discordapp.com', 'discord.gg', 'discord.media'],
    keywords: ['discord', 'dlscord', 'discord-gift', 'discord-nitro', 'discordapp'],
    loginKeywords: ['discord', 'claim nitro'],
  },
  {
    id: 'facebook',
    name: 'Facebook',
    officialDomains: ['facebook.com', 'fb.com', 'messenger.com', 'meta.com'],
    keywords: ['facebook', 'faceb00k', 'fb-security', 'meta-verify'],
    loginKeywords: ['facebook', 'log into facebook', 'messenger'],
  },
  {
    id: 'microsoft',
    name: 'Microsoft',
    officialDomains: ['microsoft.com', 'login.microsoftonline.com', 'live.com', 'outlook.com', 'office.com', 'azure.com'],
    keywords: ['microsoft', 'mlcrosoft', 'outlook', 'office365', 'onedrive'],
    loginKeywords: ['microsoft', 'outlook', 'office 365'],
  },
  {
    id: 'paypal',
    name: 'PayPal',
    officialDomains: ['paypal.com', 'paypalobjects.com'],
    keywords: ['paypal', 'paypa1', 'paypal-security', 'paypal-verify'],
    loginKeywords: ['paypal', 'log in to your paypal account'],
  },
  {
    id: 'whatsapp',
    name: 'WhatsApp',
    officialDomains: ['whatsapp.com', 'web.whatsapp.com', 'wa.me'],
    keywords: ['whatsapp', 'whatsap', 'whatsapp-web'],
    loginKeywords: ['whatsapp web', 'whatsapp'],
  },
  {
    id: 'openai',
    name: 'OpenAI / ChatGPT',
    officialDomains: ['chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com'],
    keywords: ['chatgpt', 'openai'],
    loginKeywords: ['chatgpt', 'openai'],
  },
];

export const TRUSTED_PAYMENT_AND_AUTH_PROVIDERS = [
  'stripe.com',
  'checkout.stripe.com',
  'paypal.com',
  'accounts.google.com',
  'login.microsoftonline.com',
  'auth.openai.com',
  'github.com',
  'appleid.apple.com',
  'auth0.com',
  'okta.com',
];

/**
 * Recognized CDN, security-challenge, and observability domains commonly used by modern web apps.
 * Used to avoid false positives in script/telemetry monitoring (never bypasses threat-intel blocklists).
 */
export const RECOGNIZED_INFRASTRUCTURE_DOMAINS = [
  'oaistatic.com',
  'oaiusercontent.com',
  'openai.com',
  'chatgpt.com',
  'cloudflare.com',
  'cloudflareinsights.com',
  'googleapis.com',
  'gstatic.com',
  'googletagmanager.com',
  'jsdelivr.net',
  'unpkg.com',
  'cdnjs.cloudflare.com',
  'cloudfront.net',
  'datadoghq.com',
  'sentry.io',
  'statsigapi.net',
  'featuregates.org',
  'stripe.com',
  'hcaptcha.com',
  'recaptcha.net',
  'intercom.io',
  'intercomcdn.com',
];

export const KNOWN_URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  's.id',
]);

export interface LocalThreatEntry {
  domain: string;
  category: ThreatCategory;
  reason: string;
  severity: 'high' | 'critical';
}

/**
 * Reserved/fictional demonstration domains for safe testing and local threat intelligence.
 * Never includes real brand domains as malicious.
 */
export const LOCAL_MALICIOUS_DOMAINS: LocalThreatEntry[] = [
  {
    domain: 'malicious-test.example',
    category: 'malicious_domain',
    reason: 'Confirmed malicious test domain in local threat intelligence',
    severity: 'critical',
  },
  {
    domain: 'phishing-test.invalid',
    category: 'phishing',
    reason: 'Confirmed phishing test domain in local threat intelligence',
    severity: 'critical',
  },
  {
    domain: 'instagrarn-login.example',
    category: 'phishing',
    reason: 'Simulated Instagram typosquatting test domain',
    severity: 'critical',
  },
  {
    domain: 'discord-gift.example',
    category: 'phishing',
    reason: 'Simulated Discord Nitro phishing test domain',
    severity: 'critical',
  },
  {
    domain: 'google-security.example',
    category: 'phishing',
    reason: 'Simulated Google account phishing test domain',
    severity: 'critical',
  },
  {
    domain: 'credential-drop.example',
    category: 'credential_harvesting',
    reason: 'Simulated external credential drop endpoint',
    severity: 'critical',
  },
  {
    domain: 'session-exfil.example',
    category: 'session_theft',
    reason: 'Simulated session exfiltration endpoint',
    severity: 'critical',
  },
];

export const DEFAULT_RULE_WEIGHTS: Record<string, number> = {
  KNOWN_MALICIOUS_DOMAIN: 60,
  STRONG_BRAND_IMPERSONATION: 35,
  MODERATE_BRAND_SIMILARITY: 20,
  HOMOGLYPH_OR_PUNYCODE: 30,
  IP_ADDRESS_URL: 25,
  URL_SHORTENER: 15,
  OBFUSCATED_URL_ENCODING: 20,
  SUSPICIOUS_REDIRECT_PARAM: 20,
  EXCESSIVE_SUBDOMAINS: 15,
  EXTERNAL_LOGIN_FORM: 25,
  INSECURE_LOGIN_FORM: 30,
  HIDDEN_MISLEADING_LINKS: 15,
  SUSPICIOUS_REDIRECT_CHAIN: 20,
  OPEN_REDIRECT_PATTERN: 20,
  INSECURE_AUTH_COOKIE: 15,
  OVERBROAD_COOKIE_SCOPE: 10,
  SUSPICIOUS_COOKIE_ACCESS: 20,
  UNUSUAL_EXTERNAL_TRANSMISSION: 25,
  CORRELATED_SESSION_THEFT: 35,
  SUSPICIOUS_SCRIPT_INJECTION: 20,
};

export const DEFAULT_SETTINGS: SessionGuardSettings = {
  globalProtection: true,
  pauseUntil: null,
  modules: {
    linkProtection: true,
    phishingDetection: true,
    redirectAnalysis: true,
    cookieAuditing: true,
    sessionTheftMonitoring: true,
    notifications: true,
    mainWorldHook: true,
  },
  thresholds: {
    warn: 30,
    high: 60,
    critical: 80,
  },
  enabledRules: Object.fromEntries(
    Object.keys(DEFAULT_RULE_WEIGHTS).map((key) => [key, true])
  ),
  ruleWeights: { ...DEFAULT_RULE_WEIGHTS },
  allowlist: [],
  blocklist: [],
  falsePositives: [],
  threatIntel: {
    externalProviderEnabled: false,
    providerType: 'none',
    apiKey: '',
    cacheTtlMinutes: 30,
  },
  privacy: {
    eventRetentionDays: 30,
    maxEvents: 500,
    redactQueryParams: true,
    deepCookieAuditEnabled: false,
  },
};

export const RULE_DESCRIPTIONS: Record<string, string> = {
  KNOWN_MALICIOUS_DOMAIN: 'Known malicious or blocklisted destination domain',
  STRONG_BRAND_IMPERSONATION: 'Strong domain/typosquatting impersonation of a protected brand',
  MODERATE_BRAND_SIMILARITY: 'Moderate lexical similarity to a protected brand domain',
  HOMOGLYPH_OR_PUNYCODE: 'Punycode (xn--) or lookalike Unicode character obfuscation',
  IP_ADDRESS_URL: 'Direct IPv4/IPv6 host instead of a verifiable domain name',
  URL_SHORTENER: 'Known URL shortener hiding the final destination',
  OBFUSCATED_URL_ENCODING: 'Excessive percent-encoding, @-credential trick, or URL obfuscation',
  SUSPICIOUS_REDIRECT_PARAM: 'Query parameter embedding another destination URL',
  EXCESSIVE_SUBDOMAINS: 'Deeply nested subdomains mimicking legitimate hostnames',
  EXTERNAL_LOGIN_FORM: 'Password form submitting credentials to a different domain',
  INSECURE_LOGIN_FORM: 'Password input served or submitted over unencrypted HTTP',
  HIDDEN_MISLEADING_LINKS: 'Hidden or mismatched link href vs visible destination text',
  SUSPICIOUS_REDIRECT_CHAIN: 'Multiple consecutive or cross-domain redirects',
  OPEN_REDIRECT_PATTERN: 'Observable open-redirect chain pattern',
  INSECURE_AUTH_COOKIE: 'Auth-like cookie missing HttpOnly, Secure, or SameSite safeguards',
  OVERBROAD_COOKIE_SCOPE: 'Cookie scoped overly broadly across parent domain or root path',
  SUSPICIOUS_COOKIE_ACCESS: 'Repeated or suspicious script access to document.cookie',
  UNUSUAL_EXTERNAL_TRANSMISSION: 'External fetch/XHR/sendBeacon carrying cookie-like or sensitive markers',
  CORRELATED_SESSION_THEFT: 'Correlated cookie access followed by unexpected third-party network call',
  SUSPICIOUS_SCRIPT_INJECTION: 'Dynamic injection of external script elements near authentication context',
};

export const SENSITIVE_QUERY_KEYS = [
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'code',
  'session',
  'sessionid',
  'sid',
  'password',
  'passwd',
  'secret',
  'key',
  'api_key',
  'apikey',
  'jwt',
  'cookie',
  'credential',
];

export const STORAGE_KEYS = {
  SETTINGS: 'sg_settings',
  EVENTS: 'sg_events',
  PAGE_REPORTS: 'sg_page_reports',
  STATS: 'sg_stats',
  PENDING_WARNINGS: 'sg_pending_warnings',
  ONE_TIME_OVERRIDES: 'sg_one_time_overrides',
  INTEL_CACHE: 'sg_intel_cache',
} as const;
