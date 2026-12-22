/* =========================================================================
   InspectPhishing CLIENT-SIDE HEURISTIC ENGINE
   ========================================================================= */

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'update', 'secure',
  'account', 'banking', 'confirm', 'suspend', 'restricted', 'wallet',
  'password', 'billing', 'unlock', 'support', 'alert', 'auth', 'recover'
];

const SHORTENER_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
  'buff.ly', 'rb.gy', 'cutt.ly', 'shorturl.at', 'tiny.cc'
]);

const HIGH_ABUSE_TLDS = new Set([
  'xyz', 'top', 'tk', 'ml', 'ga', 'cf', 'gq', 'work', 'click', 'link', 'zip', 'mov'
]);

const PROTECTED_BRANDS = [
  'google', 'paypal', 'microsoft', 'apple', 'amazon', 'instagram',
  'facebook', 'netflix', 'github', 'dropbox', 'linkedin', 'binance', 'coinbase'
];

// In-memory session scan history
let sessionHistory = [];

/**
 * Defangs a URL so it cannot be accidentally clicked when shared
 */
function defangUrl(urlStr) {
  return urlStr
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]');
}

/**
 * Toggles mobile slide-out drawer visibility
 */
function toggleMobileSidebar(open) {
  const sidebar = document.getElementById('appSidebar');
  const backdrop = document.getElementById('sidebarBackdrop');
  if (open) {
    sidebar.classList.add('open');
    backdrop.classList.add('show');
  } else {
    sidebar.classList.remove('open');
    backdrop.classList.remove('show');
  }
}

/**
 * Switches between "scanner" and "about" views
 */
function switchTab(tabName) {
  const scannerSection = document.getElementById('scannerSection');
  const aboutSection = document.getElementById('aboutSection');
  const navScannerBtn = document.getElementById('navScannerBtn');
  const navAboutBtn = document.getElementById('navAboutBtn');
  const topbarTitle = document.getElementById('topbarTitle');

  if (tabName === 'about') {
    scannerSection.classList.add('view-hidden');
    aboutSection.classList.remove('view-hidden');
    navScannerBtn.classList.remove('active');
    navAboutBtn.classList.add('active');
    topbarTitle.textContent = 'About & Triage Methodology';
  } else {
    aboutSection.classList.add('view-hidden');
    scannerSection.classList.remove('view-hidden');
    navAboutBtn.classList.remove('active');
    navScannerBtn.classList.add('active');
    topbarTitle.textContent = 'InspectPhishing URL Scanner';
  }

  toggleMobileSidebar(false);
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

/**
 * Inline banner helpers (replaces browser alert())
 */
function showBanner(message) {
  const banner = document.getElementById('inlineBanner');
  document.getElementById('inlineBannerText').textContent = message;
  banner.classList.remove('view-hidden');
}

function hideBanner() {
  document.getElementById('inlineBanner').classList.add('view-hidden');
}

/**
 * Computes Levenshtein edit distance between two strings
 */
function levenshteinDistance(a, b) {
  const dp = Array.from({ length: a.length + 1 }, () => new Array(b.length + 1).fill(0));
  for (let i = 0; i <= a.length; i++) dp[i][0] = i;
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;

  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost
      );
    }
  }
  return dp[a.length][b.length];
}

/**
 * Normalizes common leetspeak/homoglyph substitutions
 */
function normalizeHomoglyphs(label) {
  return label
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

/**
 * Performs optional passive DNS-over-HTTPS check via Google Public DNS
 */
async function checkDnsResolution(hostname) {
  const statusEl = document.getElementById('dnsStatusTag');
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    statusEl.textContent = 'Direct IPv4 Host';
    return;
  }

  statusEl.textContent = 'Checking DNS...';
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3500);
    const res = await fetch(
      `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=A`,
      { signal: controller.signal }
    );
    clearTimeout(timeoutId);

    if (!res.ok) {
      statusEl.textContent = 'DNS Lookup Skipped';
      return;
    }
    const data = await res.json();
    if (data.Status === 0 && Array.isArray(data.Answer) && data.Answer.length > 0) {
      statusEl.textContent = `DNS Resolved (${data.Answer[0].data})`;
    } else if (data.Status === 3) {
      statusEl.textContent = 'NXDOMAIN (Unregistered)';
    } else {
      statusEl.textContent = 'No A Record Found';
    }
  } catch {
    statusEl.textContent = 'Passive Offline Mode';
  }
}

/**
 * Core URL Heuristic Evaluation Engine
 */
function evaluateUrl(rawInput) {
  let normalized = rawInput.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = 'http://' + normalized;
  }

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname || (!hostname.includes('.') && hostname !== 'localhost')) {
    return null;
  }

  const cleanHost = hostname.replace(/^www\./, '');
  const labels = cleanHost.split('.');
  const tld = labels.length > 1 ? labels[labels.length - 1] : '';
  const registrableLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0];
  const subdomainParts = labels.length > 2 ? labels.slice(0, -2) : [];

  let score = 0;
  const indicators = [];

  // 0. IDN / Punycode Homograph Check
  if (hostname.includes('xn--')) {
    score += 40;
    indicators.push({
      title: 'IDN / Punycode Homograph Prefix ("xn--")',
      detail: 'Internationalized domain encoding detected—often used to disguise non-Latin lookalike characters as trusted brands.',
      points: 40,
      severity: 'high'
    });
  }

  // 1. Transport Protocol Check
  if (parsed.protocol === 'http:') {
    score += 20;
    indicators.push({
      title: 'Unencrypted HTTP Protocol',
      detail: 'Link uses plaintext HTTP instead of TLS-encrypted HTTPS, exposing credentials to interception.',
      points: 20,
      severity: 'high'
    });
  }

  // 2. Raw IPv4 Address Hostname
  const isIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(cleanHost);
  if (isIpHost) {
    score += 35;
    indicators.push({
      title: 'Raw IPv4 Address Used as Hostname',
      detail: `Host "${cleanHost}" bypasses domain registration transparency—a hallmark of disposable phishing servers.`,
      points: 35,
      severity: 'high'
    });
  }

  // 3. '@' Credential / Host Obfuscation
  if (rawInput.includes('@')) {
    score += 25;
    indicators.push({
      title: 'URL "@" Obfuscation Detected',
      detail: 'Browsers ignore text before "@" in authority sections, allowing attackers to disguise the true destination domain.',
      points: 25,
      severity: 'high'
    });
  }

  // 4. URL Shortener Domain
  if (SHORTENER_DOMAINS.has(cleanHost)) {
    score += 25;
    indicators.push({
      title: `URL Shortener Service (${cleanHost})`,
      detail: 'Shortened links mask the final landing domain and redirect chain until clicked.',
      points: 25,
      severity: 'med'
    });
  }

  // 5. High-Abuse TLD
  if (!isIpHost && HIGH_ABUSE_TLDS.has(tld)) {
    score += 15;
    indicators.push({
      title: `High-Abuse Top-Level Domain (.${tld})`,
      detail: `The .${tld} TLD experiences elevated automated phishing registration rates.`,
      points: 15,
      severity: 'med'
    });
  }

  // 6. Subdomain Nesting & Multiple Hyphens
  if (!isIpHost && subdomainParts.length >= 2) {
    score += 15;
    indicators.push({
      title: `Deep Subdomain Nesting (${subdomainParts.length} levels)`,
      detail: `Multi-level subdomains (${subdomainParts.join('.')}) are frequently used to push the true root domain out of view.`,
      points: 15,
      severity: 'med'
    });
  }

  const hyphenCount = (cleanHost.match(/-/g) || []).length;
  if (hyphenCount >= 3) {
    score += 12;
    indicators.push({
      title: `Excessive Hyphens in Domain (${hyphenCount} hyphens)`,
      detail: 'Lookalike domains often chain multiple hyphenated words to mimic official security portals.',
      points: 12,
      severity: 'med'
    });
  }

  // 7. Brand Typosquatting / Homoglyph Spoofing
  if (!isIpHost) {
    const normalizedHostText = normalizeHomoglyphs(cleanHost);
    for (const brand of PROTECTED_BRANDS) {
      if (cleanHost.includes(brand) && registrableLabel !== brand) {
        score += 30;
        indicators.push({
          title: `Deceptive Brand Keyword ("${brand}")`,
          detail: `Domain references "${brand}" outside the official ${brand} root domain.`,
          points: 30,
          severity: 'high'
        });
        break;
      }

      const normalizedLabel = normalizeHomoglyphs(registrableLabel);
      const dist = levenshteinDistance(normalizedLabel, brand);
      if (registrableLabel !== brand && (normalizedLabel === brand || (dist === 1 && brand.length >= 5))) {
        score += 35;
        indicators.push({
          title: `Suspected Brand Typosquatting ("${registrableLabel}" ≈ "${brand}")`,
          detail: 'Domain spelling or character substitution closely imitates a high-value brand.',
          points: 35,
          severity: 'high'
        });
        break;
      } else if (normalizedHostText.includes(brand) && !cleanHost.includes(brand)) {
        score += 35;
        indicators.push({
          title: `Homoglyph Spoofing Detected ("${brand}")`,
          detail: 'Character substitution (such as 1 for l or 0 for o) mimics a protected brand name.',
          points: 35,
          severity: 'high'
        });
        break;
      }
    }
  }

  // 8. Phishing Urgency & Credential Keywords
  const lowerFull = normalized.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => lowerFull.includes(kw));
  if (matchedKeywords.length > 0) {
    const kwPoints = Math.min(matchedKeywords.length * 7, 24);
    score += kwPoints;
    indicators.push({
      title: `Urgency / Credential Keywords (${matchedKeywords.length} matched)`,
      detail: `Detected high-risk terms: ${matchedKeywords.map((k) => `"${k}"`).join(', ')}.`,
      points: kwPoints,
      severity: matchedKeywords.length >= 2 ? 'high' : 'med'
    });
  }

  // 9. Open Redirect Query Parameters
  const redirectParams = ['redirect', 'url', 'next', 'dest', 'destination', 'redir', 'return_to'];
  const hasRedirectParam = redirectParams.some((param) => parsed.searchParams.has(param));
  if (hasRedirectParam) {
    score += 15;
    indicators.push({
      title: 'Open-Redirect Query Parameter Detected',
      detail: 'URL query string contains a forwarding parameter that can bounce victims to an external site.',
      points: 15,
      severity: 'med'
    });
  }

  const finalScore = Math.min(score, 100);
  let verdict = 'LOW RISK';
  if (finalScore >= 60) verdict = 'HIGH RISK';
  else if (finalScore >= 30) verdict = 'MEDIUM RISK';

  return {
    normalizedUrl: normalized,
    defangedUrl: defangUrl(normalized),
    protocol: parsed.protocol.replace(':', '').toUpperCase(),
    hostname: cleanHost,
    subdomainInfo: isIpHost
      ? 'N/A (IPv4 Host)'
      : subdomainParts.length > 0
        ? `${subdomainParts.length} (${subdomainParts.join('.')})`
        : '0 (Root Domain)',
    pathAndQuery: (parsed.pathname || '/') + (parsed.search || ''),
    score: finalScore,
    verdict,
    indicators,
    topSignal: indicators.length > 0 ? indicators[0].title : 'Clean Structural Profile',
    timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  };
}

/**
 * Renders analysis report into the UI
 */
function renderReport(report) {
  const scoreEl = document.getElementById('riskScoreValue');
  const badgeEl = document.getElementById('riskVerdictBadge');
  const gaugeEl = document.getElementById('riskGaugeBar');
  const summaryEl = document.getElementById('verdictSummary');
  const defangEl = document.getElementById('defangedOutput');

  let color = 'var(--risk-low)';
  let badgeClass = 'risk-badge risk-low-badge';
  let badgeIcon = 'bi-shield-check';
  let summaryText = 'No major phishing heuristics triggered. Still verify the sender and domain spelling before entering credentials.';

  if (report.verdict === 'HIGH RISK') {
    color = 'var(--risk-high)';
    badgeClass = 'risk-badge risk-high-badge';
    badgeIcon = 'bi-exclamation-octagon-fill';
    summaryText = 'Multiple strong phishing indicators detected. Do NOT enter passwords, payment details, or 2FA codes on this link.';
  } else if (report.verdict === 'MEDIUM RISK') {
    color = 'var(--risk-med)';
    badgeClass = 'risk-badge risk-med-badge';
    badgeIcon = 'bi-exclamation-triangle-fill';
    summaryText = 'Suspicious structural traits found. Independently verify this URL through official channels before proceeding.';
  }

  scoreEl.style.color = color;
  scoreEl.innerHTML = `${report.score}<span style="font-size: 1.25rem; color: var(--text-muted); font-weight: 600;">/100</span>`;

  badgeEl.className = badgeClass;
  badgeEl.innerHTML = `<i class="bi ${badgeIcon}"></i> ${report.verdict}`;

  gaugeEl.style.width = `${Math.max(report.score, 4)}%`;
  gaugeEl.style.backgroundColor = color;
  if (summaryEl) summaryEl.textContent = summaryText;
  if (defangEl) defangEl.textContent = report.defangedUrl;

  // Update Parsed Anatomy
  document.getElementById('anatomyProtocol').textContent = report.protocol;
  document.getElementById('anatomyHost').textContent = report.hostname;
  document.getElementById('anatomySubdomains').textContent = report.subdomainInfo;
  document.getElementById('anatomyPath').textContent = report.pathAndQuery;

  // Update Heuristic Breakdown List
  const listEl = document.getElementById('indicatorsList');
  const countEl = document.getElementById('indicatorCountLabel');
  countEl.textContent = `${report.indicators.length} ${report.indicators.length === 1 ? 'signal' : 'signals'} triggered`;

  if (report.indicators.length === 0) {
    listEl.innerHTML = `
      <div class="indicator-item" style="border-color: rgba(16, 185, 129, 0.28);">
        <div>
          <div style="font-weight: 600; color: #34d399; font-size: 0.9rem; margin-bottom: 0.2rem;">
            <i class="bi bi-check-circle-fill"></i> Clean Structural Profile
          </div>
          <div style="font-size: 0.82rem; color: var(--text-secondary);">
            HTTPS enforced, standard domain hierarchy, and no brand spoofing or urgency keywords matched.
          </div>
        </div>
        <span class="indicator-points" style="background: rgba(16, 185, 129, 0.15); color: #34d399;">+0 pts</span>
      </div>
    `;
  } else {
    listEl.innerHTML = report.indicators
      .map((item) => {
        const pillStyle =
          item.severity === 'high'
            ? 'background: rgba(239, 68, 68, 0.16); color: #f87171;'
            : 'background: rgba(245, 158, 11, 0.16); color: #fbbf24;';
        return `
          <div class="indicator-item">
            <div>
              <div style="font-weight: 600; color: #fff; font-size: 0.9rem; margin-bottom: 0.2rem;">
                ${escapeHtml(item.title)}
              </div>
              <div style="font-size: 0.82rem; color: var(--text-secondary); line-height: 1.45;">
                ${escapeHtml(item.detail)}
              </div>
            </div>
            <span class="indicator-points" style="${pillStyle}">+${item.points} pts</span>
          </div>
        `;
      })
      .join('');
  }

  // Passive DNS lookup
  checkDnsResolution(report.hostname);
}

/**
 * Escapes HTML entities to prevent XSS when rendering user-supplied URLs
 */
function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Updates session scan history table
 */
function addToSessionHistory(report) {
  sessionHistory = [
    report,
    ...sessionHistory.filter((entry) => entry.normalizedUrl !== report.normalizedUrl)
  ].slice(0, 10);
  renderSessionHistory();
}

function renderSessionHistory() {
  const tbody = document.getElementById('historyTableBody');
  const exportBtn = document.getElementById('exportCsvBtn');

  if (sessionHistory.length === 0) {
    if (exportBtn) exportBtn.disabled = true;
    tbody.innerHTML = `
      <tr>
        <td colspan="5" style="text-align: center; color: var(--text-muted); padding: 1.25rem;">
          No URLs inspected in this session yet.
        </td>
      </tr>
    `;
    return;
  }

  if (exportBtn) {
    exportBtn.disabled = false;
    exportBtn.onclick = () => exportHistoryToCsv(sessionHistory);
  }

  tbody.innerHTML = sessionHistory
    .map((item, index) => {
      const badgeCls =
        item.verdict === 'HIGH RISK'
          ? 'risk-high-badge'
          : item.verdict === 'MEDIUM RISK'
            ? 'risk-med-badge'
            : 'risk-low-badge';
      return `
        <tr onclick="reInspectHistory(${index})" title="Click to re-inspect">
          <td class="font-mono" style="max-width: 310px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: #e2e8f0;">
            ${escapeHtml(item.normalizedUrl)}
          </td>
          <td class="font-mono" style="color: var(--accent-cyan);">${escapeHtml(item.hostname)}</td>
          <td style="font-weight: 700;">${item.score}/100</td>
          <td><span class="risk-badge ${badgeCls}" style="padding: 0.22rem 0.6rem; font-size: 0.7rem;">${item.verdict}</span></td>
          <td style="color: var(--text-muted); font-size: 0.8rem;">${item.timestamp}</td>
        </tr>
      `;
    })
    .join('');
}

function reInspectHistory(index) {
  const item = sessionHistory[index];
  if (!item) return;
  document.getElementById('urlInput').value = item.normalizedUrl;
  renderReport(item);
  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function clearSessionHistory() {
  sessionHistory = [];
  renderSessionHistory();
}

/**
 * Exports session scan history to a downloadable CSV file
 */
function exportHistoryToCsv(historyArray) {
  if (!historyArray || historyArray.length === 0) return;

  const headers = ['Timestamp', 'Defanged URL', 'Hostname', 'Risk Score', 'Verdict', 'Top Signal'];
  const rows = historyArray.map((item) => [
    `"${item.timestamp}"`,
    `"${item.defangedUrl}"`,
    `"${item.hostname}"`,
    item.score,
    `"${item.verdict}"`,
    `"${(item.topSignal || 'None').replace(/"/g, '""')}"`
  ]);

  const csvContent = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `InspectPhishing_report_${new Date().toISOString().slice(0, 10)}.csv`;
  link.click();
  URL.revokeObjectURL(link.href);
}

/**
 * Form submission & quick-sample handlers
 */
function handleInspectSubmit(event) {
  event.preventDefault();
  hideBanner();

  const inputEl = document.getElementById('urlInput');
  const rawUrl = inputEl.value.trim();

  if (!rawUrl) {
    showBanner('Please enter a URL to inspect (for example: https://example.com).');
    inputEl.focus();
    return;
  }

  const report = evaluateUrl(rawUrl);
  if (!report) {
    showBanner('Unable to parse a valid domain or IP host from that input. Check the URL format and try again.');
    inputEl.focus();
    return;
  }

  renderReport(report);
  addToSessionHistory(report);
}

function runSample(sampleUrl) {
  hideBanner();
  const inputEl = document.getElementById('urlInput');
  inputEl.value = sampleUrl;
  const report = evaluateUrl(sampleUrl);
  if (report) {
    renderReport(report);
    addToSessionHistory(report);
  }
}

// Initialize default scan & copy button listener on page load
document.addEventListener('DOMContentLoaded', () => {
  const copyBtn = document.getElementById('copyDefangBtn');
  if (copyBtn) {
    copyBtn.addEventListener('click', () => {
      const text = document.getElementById('defangedOutput')?.textContent;
      if (!text) return;
      navigator.clipboard.writeText(text);
      copyBtn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied';
      setTimeout(() => {
        copyBtn.innerHTML = '<i class="bi bi-clipboard me-1"></i>Copy';
      }, 1500);
    });
  }

  const initialUrl = 'https://www.github.com/security';
  document.getElementById('urlInput').value = initialUrl;
  const initialReport = evaluateUrl(initialUrl);
  if (initialReport) {
    renderReport(initialReport);
    addToSessionHistory(initialReport);
  }
});

/*Qr code scanner js */
/* =========================================================================
   QR CODE IMAGE UPLOAD & LOCAL DECODER ("QUISHING" TRIAGE)
   ========================================================================= */
function decodeQrImageFile(file) {
  if (!file || !file.type.startsWith('image/')) {
    showBanner('Please upload a valid image file (PNG, JPG, WebP, or screenshot) containing a QR code.');
    return;
  }

  hideBanner();
  const statusEl = document.getElementById('qrScanStatus');
  if (statusEl) statusEl.textContent = `Decoding "${file.name}"...`;

  const reader = new FileReader();
  reader.onload = (e) => {
    const img = new Image();
    img.onload = () => {
      const canvas = document.getElementById('qrCanvas');
      const ctx = canvas.getContext('2d');

      // Scale down oversized screenshots for fast, accurate QR detection
      const maxDim = 1000;
      const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
      canvas.width = Math.round(img.width * scale);
      canvas.height = Math.round(img.height * scale);

      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);

      if (typeof jsQR !== 'function') {
        showBanner('QR decoder library failed to load. Check your internet connection and refresh.');
        return;
      }

      const qrResult = jsQR(imageData.data, imageData.width, imageData.height);

      if (!qrResult || !qrResult.data) {
        if (statusEl) statusEl.textContent = 'No QR code detected in that image.';
        showBanner('No readable QR code was found in that image. Try cropping closer to the QR square.');
        return;
      }

      const decodedPayload = qrResult.data.trim();
      document.getElementById('urlInput').value = decodedPayload;

      // Run decoded QR link through the existing heuristic engine
      const report = evaluateUrl(decodedPayload);
      if (report) {
        if (statusEl) {
          statusEl.innerHTML = `<span class="text-info">QR Extracted:</span> <code>${escapeHtml(report.hostname)}</code>`;
        }
        renderReport(report);
        addToSessionHistory(report);
      } else {
        // Handles non-web QR payloads (e.g., upi:// payment links, tel:, WIFI:, or plain text)
        if (statusEl) statusEl.textContent = 'Non-URL QR payload extracted.';
        showBanner(`QR code contains a non-web payload: "${decodedPayload}" — verify carefully before opening.`);
      }
    };
    img.src = e.target.result;
  };
  reader.readAsDataURL(file);
}

// Wire up QR button click & drag-and-drop events
document.addEventListener('DOMContentLoaded', () => {
  const qrBtn = document.getElementById('qrUploadBtn');
  const qrInput = document.getElementById('qrFileInput');

  if (!qrBtn || !qrInput) return;

  qrBtn.addEventListener('click', () => qrInput.click());

  qrInput.addEventListener('change', (e) => {
    if (e.target.files && e.target.files[0]) {
      decodeQrImageFile(e.target.files[0]);
      qrInput.value = ''; // Reset so the same file can be re-uploaded if needed
    }
  });

  // Allow dragging and dropping a QR screenshot directly onto the button
  qrBtn.addEventListener('dragover', (e) => {
    e.preventDefault();
    qrBtn.classList.add('drag-active');
  });

  qrBtn.addEventListener('dragleave', () => {
    qrBtn.classList.remove('drag-active');
  });

  qrBtn.addEventListener('drop', (e) => {
    e.preventDefault();
    qrBtn.classList.remove('drag-active');
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      decodeQrImageFile(e.dataTransfer.files[0]);
    }
  });
});


