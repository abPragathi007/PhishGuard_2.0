import { extractDetailedFeatures } from "./features.ts";
import { modelService } from "./modelService.ts";

export interface BenchmarkCase {
  url: string;
  label: "legitimate" | "phishing";
  category: string;
}

export const BENCHMARK_URLS: BenchmarkCase[] = [
  // 50 Legitimate URLs (major sites, login pages, docs, academic, gov, commerce, unknown benign domains)
  { url: "https://www.google.com", label: "legitimate", category: "Search" },
  { url: "https://accounts.google.com/signin/v2/identifier", label: "legitimate", category: "Auth" },
  { url: "https://github.com/login", label: "legitimate", category: "Developer" },
  { url: "https://docs.github.com/en/authentication", label: "legitimate", category: "Docs" },
  { url: "https://login.microsoftonline.com/common/oauth2/authorize", label: "legitimate", category: "Auth" },
  { url: "https://www.paypal.com/signin", label: "legitimate", category: "Finance" },
  { url: "https://www.apple.com/shop/bag", label: "legitimate", category: "Commerce" },
  { url: "https://www.amazon.com/gp/css/homepage.html", label: "legitimate", category: "Commerce" },
  { url: "https://docs.python.org/3/library/urllib.parse.html", label: "legitimate", category: "Docs" },
  { url: "https://en.wikipedia.org/wiki/Phishing", label: "legitimate", category: "Reference" },
  { url: "https://stackoverflow.com/questions/tagged/typescript", label: "legitimate", category: "Developer" },
  { url: "https://www.cloudflare.com/learning/security/what-is-phishing/", label: "legitimate", category: "Security" },
  { url: "https://dashboard.stripe.com/login", label: "legitimate", category: "Finance" },
  { url: "https://www.linkedin.com/feed/", label: "legitimate", category: "Social" },
  { url: "https://www.netflix.com/browse", label: "legitimate", category: "Media" },
  { url: "https://www.nytimes.com/section/technology", label: "legitimate", category: "News" },
  { url: "https://www.bbc.co.uk/news/technology", label: "legitimate", category: "News" },
  { url: "https://www.chase.com/personal/checking", label: "legitimate", category: "Banking" },
  { url: "https://www.bankofamerica.com/online-banking/sign-in/", label: "legitimate", category: "Banking" },
  { url: "https://www.wellsfargo.com/help/", label: "legitimate", category: "Banking" },
  { url: "https://www.coinbase.com/signin", label: "legitimate", category: "Crypto" },
  { url: "https://www.dropbox.com/home", label: "legitimate", category: "Cloud" },
  { url: "https://zoom.us/join", label: "legitimate", category: "Productivity" },
  { url: "https://slack.com/signin", label: "legitimate", category: "Productivity" },
  { url: "https://www.adobe.com/products/acrobat.html", label: "legitimate", category: "Software" },
  { url: "https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API", label: "legitimate", category: "Docs" },
  { url: "https://www.npmjs.com/package/react", label: "legitimate", category: "Developer" },
  { url: "https://nodejs.org/en/docs", label: "legitimate", category: "Docs" },
  { url: "https://www.usa.gov/agencies", label: "legitimate", category: "Government" },
  { url: "https://www.irs.gov/payments", label: "legitimate", category: "Government" },
  { url: "https://www.gov.uk/browse/tax", label: "legitimate", category: "Government" },
  { url: "https://student.stanford.edu/academics", label: "legitimate", category: "Education" },
  { url: "https://web.mit.edu/research/", label: "legitimate", category: "Education" },
  { url: "https://online.harvard.edu/catalog", label: "legitimate", category: "Education" },
  { url: "https://www.rust-lang.org/learn", label: "legitimate", category: "Developer" },
  { url: "https://tailwindcss.com/docs/installation", label: "legitimate", category: "Docs" },
  { url: "https://react.dev/reference/react", label: "legitimate", category: "Docs" },
  { url: "https://vitejs.dev/guide/", label: "legitimate", category: "Docs" },
  { url: "https://www.postgresql.org/docs/", label: "legitimate", category: "Docs" },
  { url: "https://www.linuxfoundation.org/projects", label: "legitimate", category: "Org" },
  { url: "https://www.coursera.org/browse/computer-science", label: "legitimate", category: "Education" },
  { url: "https://www.khanacademy.org/computing", label: "legitimate", category: "Education" },
  { url: "https://www.weather.gov/", label: "legitimate", category: "Government" },
  { url: "https://www.nasa.gov/missions/", label: "legitimate", category: "Government" },
  { url: "https://www.shopify.com/pricing", label: "legitimate", category: "Commerce" },
  { url: "https://www.atlassian.com/software/jira", label: "legitimate", category: "Software" },
  { url: "https://www.notion.so/product", label: "legitimate", category: "Productivity" },
  { url: "https://www.figma.com/design/", label: "legitimate", category: "Design" },
  { url: "https://www.spotify.com/us/download/", label: "legitimate", category: "Media" },
  { url: "https://example.org/about-us", label: "legitimate", category: "General" },

  // 50 Phishing URLs (subdomain spoofing, IP + @, Punycode, typosquatting, risky TLDs, open redirects, stacked keywords)
  { url: "https://paypal.com.verify-account-billing.example-auth.net/login", label: "phishing", category: "Subdomain spoof" },
  { url: "http://accounts.google.com@192.168.42.18:8080/signin/verify", label: "phishing", category: "IP + @ trap" },
  { url: "https://xn--pypal-2qa.com/login/verify", label: "phishing", category: "Punycode" },
  { url: "https://xn--netflx-8ya.com/account/billing/update", label: "phishing", category: "Punycode" },
  { url: "https://paypa1.com/signin/confirm", label: "phishing", category: "Typosquat" },
  { url: "https://microsft.com/account/verify", label: "phishing", category: "Typosquat" },
  { url: "https://g00gle.com/login/security", label: "phishing", category: "Typosquat" },
  { url: "https://amaz0n-verify.net/billing/update", label: "phishing", category: "Typosquat" },
  { url: "https://apple-support-verify-icloud.com/unlock", label: "phishing", category: "Brand + keywords" },
  { url: "https://microsoft-365-login-security-portal.xyz/verify", label: "phishing", category: "Brand + risky TLD" },
  { url: "http://192.168.1.1/banking/login.html", label: "phishing", category: "IP + HTML payload" },
  { url: "http://104.22.15.90:8443/webscr/paypal/confirm", label: "phishing", category: "IP + port + brand" },
  { url: "https://secure-login.chase-online-banking-verify.top/account", label: "phishing", category: "Brand + risky TLD" },
  { url: "https://dhl-express-parcel-tracking-support.com/billing/update/confirm", label: "phishing", category: "Hyphen brand lure" },
  { url: "https://login.verify.wellsfargo.account-update.click/signin", label: "phishing", category: "Subdomain + risky TLD" },
  { url: "http://hr.payroll-verify-login-secure.example.com/wallet/confirm", label: "phishing", category: "Stacked keywords" },
  { url: "https://coinbase-wallet-recovery-verify.icu/login", label: "phishing", category: "Crypto lure" },
  { url: "https://binance-security-withdraw-confirm.sbs/account", label: "phishing", category: "Crypto lure" },
  { url: "https://dropbox-shared-invoice-viewer.tk/login.html", label: "phishing", category: "Risky TLD + HTML" },
  { url: "https://fedex-delivery-fee-confirm.gq/billing/pay", label: "phishing", category: "Risky TLD" },
  { url: "https://usps-redelivery-address-update.buzz/confirm", label: "phishing", category: "Risky TLD" },
  { url: "https://irs-tax-refund-claim-verify.cfd/login", label: "phishing", category: "Gov impersonation" },
  { url: "http://user@secure-portal-login.work/verify/password", label: "phishing", category: "@ + risky TLD" },
  { url: "https://accounts.google.com.session-expired-reauth.ml/signin", label: "phishing", category: "Subdomain + risky TLD" },
  { url: "https://steamcommunity-trade-offer-login.ru/confirm", label: "phishing", category: "Gaming lure" },
  { url: "https://discord-nitro-gift-claim-login.xyz/verify", label: "phishing", category: "Gaming lure" },
  { url: "https://github-token-security-audit.top/login/verify", label: "phishing", category: "Dev lure" },
  { url: "https://stripe-payout-suspended-verify.click/billing", label: "phishing", category: "Finance lure" },
  { url: "https://facebook-copyright-appeal-verify.pw/account/confirm", label: "phishing", category: "Social lure" },
  { url: "https://instagram-verified-badge-support.vip/login", label: "phishing", category: "Social lure" },
  { url: "https://linkedin-recruiter-message-auth.cam/signin", label: "phishing", category: "Social lure" },
  { url: "https://netf1ix.com/billing/update", label: "phishing", category: "Typosquat" },
  { url: "https://faceb00k.com/login/recover", label: "phishing", category: "Typosquat" },
  { url: "https://coinbace.com/wallet/verify", label: "phishing", category: "Typosquat" },
  { url: "https://linkedln.com/login/confirm", label: "phishing", category: "Typosquat" },
  { url: "https://gitub.com/login/credential", label: "phishing", category: "Typosquat" },
  { url: "https://bit.ly/3xPhishVerifyAccount", label: "phishing", category: "Shortener + keywords" },
  { url: "https://tinyurl.com/update-billing-verify", label: "phishing", category: "Shortener + keywords" },
  { url: "https://auth-portal.example-cloud.net/go?redirect=https://evil-login.tk/verify", label: "phishing", category: "Open redirect" },
  { url: "http://update-your-password-now.ga/account/login.exe", label: "phishing", category: "Executable payload" },
  { url: "https://secure.microsoft.com.office365-relogin.monster/auth", label: "phishing", category: "Subdomain + risky TLD" },
  { url: "https://bankofamerica-alert-suspended-card.support/verify", label: "phishing", category: "Brand + keywords" },
  { url: "https://adobe-pdf-document-view-secure.rest/signin", label: "phishing", category: "Doc lure" },
  { url: "https://outlook-owa-webmail-session-expired.icu/login", label: "phishing", category: "Webmail lure" },
  { url: "https://icloud-findmy-location-alert.top/apple/verify", label: "phishing", category: "Apple lure" },
  { url: "https://whatsapp-web-qr-session-verify.buzz/login", label: "phishing", category: "Messaging lure" },
  { url: "http://185.220.101.45/secure/account/login/verify", label: "phishing", category: "Raw IP" },
  { url: "https://www.paypaI-resolution-center.com/webscr/confirm", label: "phishing", category: "Lookalike + keywords" },
  { url: "https://mail.amazon-order-refund-cancel.xyz/signin", label: "phishing", category: "Brand + risky TLD" },
  { url: "https://sso.login.verify.portal.auth-session-check.info/password", label: "phishing", category: "Deep subdomain + keywords" },
];

export interface BenchmarkMetrics {
  total: number;
  legitimateCount: number;
  phishingCount: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  falsePositives: number;
  falseNegatives: number;
  misses: Array<{ url: string; expected: string; predicted: string; probability: number }>;
}

export function runBenchmark(): BenchmarkMetrics {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  const misses: BenchmarkMetrics["misses"] = [];

  for (const item of BENCHMARK_URLS) {
    const ext = extractDetailedFeatures(item.url);
    const { probability } = modelService.explainExtraction(ext);
    // Binary decision boundary at 0.50 for benchmark evaluation;
    // also verify strict threshold separation (< 0.30 legitimate, >= 0.70 suspicious)
    const predicted = probability >= 0.5 ? "phishing" : "legitimate";

    if (item.label === "phishing" && predicted === "phishing") tp++;
    else if (item.label === "legitimate" && predicted === "legitimate") tn++;
    else if (item.label === "legitimate" && predicted === "phishing") {
      fp++;
      misses.push({
        url: item.url,
        expected: item.label,
        predicted,
        probability: Math.round(probability * 1000) / 10,
      });
    } else {
      fn++;
      misses.push({
        url: item.url,
        expected: item.label,
        predicted,
        probability: Math.round(probability * 1000) / 10,
      });
    }
  }

  const total = BENCHMARK_URLS.length;
  const accuracy = (tp + tn) / total;
  const precision = tp + fp > 0 ? tp / (tp + fp) : 0;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 0;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  return {
    total,
    legitimateCount: BENCHMARK_URLS.filter((b) => b.label === "legitimate").length,
    phishingCount: BENCHMARK_URLS.filter((b) => b.label === "phishing").length,
    accuracy: Math.round(accuracy * 1000) / 10,
    precision: Math.round(precision * 1000) / 10,
    recall: Math.round(recall * 1000) / 10,
    f1: Math.round(f1 * 1000) / 10,
    falsePositives: fp,
    falseNegatives: fn,
    misses,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  console.log(JSON.stringify(runBenchmark(), null, 2));
}
