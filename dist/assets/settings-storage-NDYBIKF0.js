import{c as t}from"./messaging--r1mqFlq.js";/**
 * @license lucide-react v0.475.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const o=[["path",{d:"M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2",key:"169zse"}]],E=t("Activity",o);/**
 * @license lucide-react v0.475.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const i=[["circle",{cx:"12",cy:"12",r:"10",key:"1mglay"}],["line",{x1:"10",x2:"10",y1:"15",y2:"9",key:"c1nkhi"}],["line",{x1:"14",x2:"14",y1:"15",y2:"9",key:"h65svq"}]],I=t("CirclePause",i);/**
 * @license lucide-react v0.475.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const n=[["circle",{cx:"12",cy:"12",r:"10",key:"1mglay"}],["polygon",{points:"10 8 16 12 10 16 10 8",key:"1cimsy"}]],S=t("CirclePlay",n);/**
 * @license lucide-react v0.475.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const a=[["path",{d:"M12 2a10 10 0 1 0 10 10 4 4 0 0 1-5-5 4 4 0 0 1-5-5",key:"laymnq"}],["path",{d:"M8.5 8.5v.01",key:"ue8clq"}],["path",{d:"M16 15.5v.01",key:"14dtrp"}],["path",{d:"M12 12v.01",key:"u5ubse"}],["path",{d:"M11 17v.01",key:"1hyl5a"}],["path",{d:"M7 14v.01",key:"uct60s"}]],O=t("Cookie",a);/**
 * @license lucide-react v0.475.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const c=[["rect",{width:"18",height:"11",x:"3",y:"11",rx:"2",ry:"2",key:"1w4ew1"}],["path",{d:"M7 11V7a5 5 0 0 1 9.9-1",key:"1mm8w8"}]],R=t("LockOpen",c);/**
 * @license lucide-react v0.475.0 - ISC
 *
 * This source code is licensed under the ISC license.
 * See the LICENSE file in the root directory of this source tree.
 */const r=[["rect",{width:"18",height:"11",x:"3",y:"11",rx:"2",ry:"2",key:"1w4ew1"}],["path",{d:"M7 11V7a5 5 0 0 1 10 0v4",key:"fwvmzm"}]],d=t("Lock",r),s={KNOWN_MALICIOUS_DOMAIN:60,STRONG_BRAND_IMPERSONATION:35,MODERATE_BRAND_SIMILARITY:20,HOMOGLYPH_OR_PUNYCODE:30,IP_ADDRESS_URL:25,URL_SHORTENER:15,OBFUSCATED_URL_ENCODING:20,SUSPICIOUS_REDIRECT_PARAM:20,EXCESSIVE_SUBDOMAINS:15,EXTERNAL_LOGIN_FORM:25,INSECURE_LOGIN_FORM:30,HIDDEN_MISLEADING_LINKS:15,SUSPICIOUS_REDIRECT_CHAIN:20,OPEN_REDIRECT_PATTERN:20,INSECURE_AUTH_COOKIE:15,OVERBROAD_COOKIE_SCOPE:10,SUSPICIOUS_COOKIE_ACCESS:20,UNUSUAL_EXTERNAL_TRANSMISSION:25,CORRELATED_SESSION_THEFT:35,SUSPICIOUS_SCRIPT_INJECTION:20};Object.fromEntries(Object.keys(s).map(e=>[e,!0]));const N={KNOWN_MALICIOUS_DOMAIN:"Known malicious or blocklisted destination domain",STRONG_BRAND_IMPERSONATION:"Strong domain/typosquatting impersonation of a protected brand",MODERATE_BRAND_SIMILARITY:"Moderate lexical similarity to a protected brand domain",HOMOGLYPH_OR_PUNYCODE:"Punycode (xn--) or lookalike Unicode character obfuscation",IP_ADDRESS_URL:"Direct IPv4/IPv6 host instead of a verifiable domain name",URL_SHORTENER:"Known URL shortener hiding the final destination",OBFUSCATED_URL_ENCODING:"Excessive percent-encoding, @-credential trick, or URL obfuscation",SUSPICIOUS_REDIRECT_PARAM:"Query parameter embedding another destination URL",EXCESSIVE_SUBDOMAINS:"Deeply nested subdomains mimicking legitimate hostnames",EXTERNAL_LOGIN_FORM:"Password form submitting credentials to a different domain",INSECURE_LOGIN_FORM:"Password input served or submitted over unencrypted HTTP",HIDDEN_MISLEADING_LINKS:"Hidden or mismatched link href vs visible destination text",SUSPICIOUS_REDIRECT_CHAIN:"Multiple consecutive or cross-domain redirects",OPEN_REDIRECT_PATTERN:"Observable open-redirect chain pattern",INSECURE_AUTH_COOKIE:"Auth-like cookie missing HttpOnly, Secure, or SameSite safeguards",OVERBROAD_COOKIE_SCOPE:"Cookie scoped overly broadly across parent domain or root path",SUSPICIOUS_COOKIE_ACCESS:"Repeated or suspicious script access to document.cookie",UNUSUAL_EXTERNAL_TRANSMISSION:"External fetch/XHR/sendBeacon carrying cookie-like or sensitive markers",CORRELATED_SESSION_THEFT:"Correlated cookie access followed by unexpected third-party network call",SUSPICIOUS_SCRIPT_INJECTION:"Dynamic injection of external script elements near authentication context"};function l(e){return!(!e||!e.globalProtection||e.pauseUntil&&e.pauseUntil>Date.now())}export{E as A,O as C,d as L,N as R,R as a,I as b,S as c,l as i};
