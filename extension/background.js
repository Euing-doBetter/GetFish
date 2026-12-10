/**
 * GetFish Background Service Worker
 * Manages local Whitelist/Blacklist cache with strict domain-boundary matching,
 * communicates with Python FastAPI backend, and logs statistics.
 */

let whitelist = [];
let blacklist = [];
let blockedCount = 0;
let currentStatus = { state: 'SAFE', label: '🟢 안전한 사이트', domain: '' };

/**
 * Normalize a raw hostname (lowercase, trim, strip trailing dot & port)
 */
function normalizeHostname(domain) {
  if (!domain || typeof domain !== 'string') return '';
  let clean = domain.trim().toLowerCase();
  if (clean.includes('://') || clean.includes('/') || clean.includes('?')) {
    try {
      clean = new URL(clean.includes('://') ? clean : `https://${clean}`).hostname.toLowerCase();
    } catch (e) {
      return '';
    }
  }
  if (clean.includes(':') && !clean.startsWith('[')) {
    clean = clean.split(':')[0];
  }
  return clean.replace(/\.+$/, '');
}

/**
 * Strict domain boundary check: exact match or proper subdomain only.
 * Prevents bypasses like 'evilnaver.com' matching 'naver.com' or 'inicis-fake.xyz' matching 'inicis'.
 */
function isDomainMatch(domain, target) {
  const clean = normalizeHostname(domain);
  const tClean = normalizeHostname(target);
  if (!clean || !tClean) return false;
  return clean === tClean || clean.endsWith('.' + tClean);
}

// Load Whitelist and Blacklist on startup
async function loadLocalLists() {
  try {
    const wlResponse = await fetch(chrome.runtime.getURL('data/whitelist.json'));
    const wlData = await wlResponse.json();
    whitelist = (wlData.whitelist || []).map(normalizeHostname).filter(Boolean);

    const blResponse = await fetch(chrome.runtime.getURL('data/blacklist.json'));
    const blData = await blResponse.json();
    blacklist = (blData.blacklist || []).map(normalizeHostname).filter(Boolean);

    // Load stats from storage
    const stored = await chrome.storage.local.get(['blockedCount']);
    if (stored.blockedCount) {
      blockedCount = stored.blockedCount;
    }

    console.log(`[GetFish Background] Loaded ${whitelist.length} whitelist domains, ${blacklist.length} blacklist domains.`);
  } catch (error) {
    console.error('[GetFish Background] Error loading lists:', error);
  }
}

const listsReady = loadLocalLists();

/**
 * Check if domain strictly matches any whitelisted official domain or its subdomains
 */
function isWhitelistedDomain(domain) {
  const clean = normalizeHostname(domain);
  if (!clean) return false;
  return whitelist.some((w) => isDomainMatch(clean, w));
}

/**
 * Check if domain strictly matches any blacklisted phishing domain or its subdomains
 */
function isBlacklistedDomain(domain) {
  const clean = normalizeHostname(domain);
  if (!clean) return false;
  return blacklist.some((b) => isDomainMatch(clean, b));
}

/**
 * Increment blocked counter and update extension badge
 */
function recordPhishingBlock(domain) {
  blockedCount++;
  chrome.storage.local.set({ blockedCount });
  chrome.action.setBadgeBackgroundColor({ color: '#EF4444' });
  chrome.action.setBadgeText({ text: '🔴' });
  currentStatus = { state: 'DANGER', label: '🔴 피싱 사이트 차단됨', domain: normalizeHostname(domain) || domain };
}

/**
 * Message Handler
 */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'VERIFY_KILL_SWITCH') {
    listsReady.then(() => {
      const rawDomain = message.domain || (sender.tab && sender.tab.url ? new URL(sender.tab.url).hostname : '');
      const domain = normalizeHostname(rawDomain);
      // If domain strictly matches whitelist (e.g. pay.naver.com, letskorail.com, gov.kr), DO NOT trigger Kill-Switch
      if (isWhitelistedDomain(domain)) {
        console.log(`[GetFish Background] Kill-switch keyword "${message.keyword}" found on whitelisted domain (${domain}). Safe pass!`);
        sendResponse({ shouldBlock: false });
      } else {
        sendResponse({ shouldBlock: true });
      }
    });
    return true;
  }

  if (message.type === 'KILL_SWITCH_TRIGGERED') {
    let domain = 'unknown';
    try {
      domain = sender.tab && sender.tab.url ? new URL(sender.tab.url).hostname : 'unknown';
    } catch (e) {}
    console.warn(`[GetFish Background] Kill-Switch triggered on ${domain} (Keyword: ${message.keyword})`);
    recordPhishingBlock(domain);
    sendResponse({ received: true });
    return true;
  }

  if (message.type === 'GET_CURRENT_STATUS') {
    listsReady.then(() => {
      const domain = normalizeHostname(message.domain || currentStatus.domain || '') || message.domain || '';
      let state = 'SAFE';
      let label = '🟢 안전한 사이트';
      let title = '안전한 일반 웹사이트';

      if (domain && isBlacklistedDomain(domain)) {
        state = 'DANGER';
        label = '🔴 피싱 사이트 차단됨';
        title = '피싱 위험 차단됨';
      } else if (domain && isWhitelistedDomain(domain)) {
        state = 'SAFE';
        label = '🟢 안전한 공식 사이트';
        title = '안전한 공식 사이트';
      } else if (currentStatus.domain === domain) {
        state = currentStatus.state;
        label = currentStatus.label;
        title = currentStatus.state === 'DANGER' ? '피싱 위험 차단됨' : '안전한 일반 웹사이트';
      }

      sendResponse({
        status: { state, label, domain, title },
        blockedCount: blockedCount
      });
    });
    return true;
  }

  if (message.type === 'ANALYZE_PAGE') {
    const data = message.data || {};
    const domain = normalizeHostname(data.domain || '');
    currentStatus = { state: 'SAFE', label: '🟢 안전한 사이트', domain };

    (async () => {
      await listsReady;

      // Step 1: Check Local Whitelist (Strict boundary, ultra-fast pass)
      if (isWhitelistedDomain(domain)) {
        console.log(`[GetFish] ${domain} matches local Whitelist. Safe!`);
        chrome.action.setBadgeText({ text: '' });
        sendResponse({ status: 'SAFE' });
        return;
      }

      // Step 2: Check Local Blacklist (Strict boundary, immediate block)
      if (isBlacklistedDomain(domain)) {
        console.warn(`[GetFish] ${domain} matches local Blacklist! Block!`);
        recordPhishingBlock(domain);

        let redirectUrl = 'https://pay.naver.com';
        if (domain.includes('toss')) redirectUrl = 'https://toss.im';
        else if (domain.includes('coupang') || domain.includes('c0upang')) redirectUrl = 'https://www.coupang.com';
        else if (domain.includes('kakao')) redirectUrl = 'https://pay.kakao.com';
        else if (domain.includes('inicis')) redirectUrl = 'https://www.inicis.com';
        else if (domain.includes('paypal') || domain.includes('paypa1') || domain.includes('pypl')) redirectUrl = 'https://www.paypal.com';

        sendResponse({
          status: 'PHISHING',
          title: '블랙리스트 악성 도메인 감지',
          reason: `현재 접속하신 <strong>${domain}</strong>은(는) 이미 신고·등록된 악성 피싱 사이트입니다.`,
          redirectUrl: redirectUrl
        });
        return;
      }

      // Step 3 & 4: Call Python FastAPI Backend for Homograph, Typosquatting & Weighted Anomaly Analysis
      // Note: External Threat Intel APIs (e.g., Google Safe Browsing) should be proxied server-side
      // so API keys are never embedded in client extension source code.
      currentStatus = { state: 'WARNING', label: '🟡 백엔드 실시간 검증 중', domain };
      chrome.action.setBadgeBackgroundColor({ color: '#F59E0B' });
      chrome.action.setBadgeText({ text: '🟡' });

      try {
        const res = await fetch('https://getfish.onrender.com/api/analyze', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(data)
        });
        const apiResult = await res.json();

        if (apiResult.is_phishing) {
          recordPhishingBlock(domain);
          sendResponse({
            status: 'PHISHING',
            title: apiResult.badge_text || '유사 사칭 도메인 감지',
            reason: apiResult.reason || '백엔드 엔진 분석 결과 공식 브랜드를 사칭하는 피싱 사이트로 판별되었습니다.',
            redirectUrl: apiResult.redirect_url || 'https://pay.naver.com'
          });
        } else {
          currentStatus = { state: 'SAFE', label: '🟢 안전한 사이트', domain };
          chrome.action.setBadgeText({ text: '' });
          sendResponse({ status: 'SAFE' });
        }
      } catch (err) {
        console.log('[GetFish] Backend API offline or error (using fallback local check):', err.message);
        currentStatus = { state: 'SAFE', label: '🟢 로컬 검증 완료 (백엔드 오프라인)', domain };
        chrome.action.setBadgeText({ text: '' });
        sendResponse({ status: 'SAFE' });
      }
    })();

    return true; // Keep message channel open for async fetch
  }
});
