/**
 * GetFish Content Script (Hardened)
 * 1. Kill-Switch: Detects prompts for Resident Registration Number / Card Password / Security Card
 *    with zero-width & whitespace normalization and MutationObserver debouncing
 * 2. DOM Scraper: Collects URL, DOM title, and form action endpoints
 * 3. Overlay Injector: XSS-safe Glassmorphism Red Alert modal with tamper resistance
 */

(function () {
  'use strict';

  let isOverlayShown = false;
  let userDismissedOverlay = false;
  let activeModalParams = null;
  let mutationDebounceTimer = null;

  // Sensitive keywords that legitimate PGs NEVER ask for directly on web checkouts
  // Stored in normalized form (lowercase, no spaces) for bypass-resistant matching
  const KILL_SWITCH_KEYWORDS = [
    { label: '주민등록번호', norm: '주민등록번호' },
    { label: '주민번호', norm: '주민번호' },
    { label: '카드 비밀번호', norm: '카드비밀번호' },
    { label: '계좌 비밀번호', norm: '계좌비밀번호' },
    { label: '공동인증서 암호', norm: '공동인증서암호' },
    { label: '공동인증서 비밀번호', norm: '공동인증서비밀번호' },
    { label: 'CVC 전체', norm: 'cvc전체' },
    { label: '보안카드', norm: '보안카드' },
    { label: 'Social Security Number', norm: 'socialsecuritynumber' },
    { label: 'Card PIN', norm: 'cardpin' },
    { label: 'ATM PIN', norm: 'atmpin' },
    { label: 'Security Card', norm: 'securitycard' }
  ];

  /**
   * Normalize text by stripping zero-width characters, invisible formatting, and whitespace
   * Prevents obfuscation such as "주 민 등 록 번 호" or zero-width space insertion.
   */
  function normalizeForKillSwitch(text) {
    if (!text) return '';
    return text
      .normalize('NFKC')
      .replace(/[\u200B-\u200D\uFEFF\u00AD]/g, '')
      .replace(/\s+/g, '')
      .toLowerCase();
  }

  /**
   * 1. Kill-Switch Detector
   * Scans inputs, placeholders, labels, and text around payment forms
   */
  function checkKillSwitch() {
    if (isOverlayShown || userDismissedOverlay) return;

    const inputs = document.querySelectorAll(
      'input[type="text"], input[type="password"], input[type="tel"], input[type="number"], input:not([type])'
    );
    if (!inputs || inputs.length === 0) return;

    for (const input of inputs) {
      let associatedText = [
        input.placeholder || '',
        input.name || '',
        input.id || '',
        input.getAttribute('aria-label') || '',
        input.value || ''
      ].join(' ');

      // Find associated label tag safely (CSS.escape prevents selector injection)
      if (input.id) {
        try {
          const escapedId = typeof CSS !== 'undefined' && CSS.escape ? CSS.escape(input.id) : input.id.replace(/"/g, '\\"');
          const label = document.querySelector(`label[for="${escapedId}"]`);
          if (label) associatedText += ' ' + label.innerText;
        } catch (e) {}
      }

      // Check immediate enclosing form group / wrapper (up to 3 levels up, if text length < 300 chars)
      let parent = input.parentElement;
      let depth = 0;
      while (parent && depth < 3) {
        if (parent.innerText && parent.innerText.length < 300) {
          associatedText += ' ' + parent.innerText;
        }
        parent = parent.parentElement;
        depth++;
      }

      const normalized = normalizeForKillSwitch(associatedText);
      if (!normalized) continue;

      for (const item of KILL_SWITCH_KEYWORDS) {
        if (normalized.includes(item.norm)) {
          chrome.runtime.sendMessage(
            { type: 'VERIFY_KILL_SWITCH', keyword: item.label, domain: window.location.hostname },
            (res) => {
              if (chrome.runtime.lastError) return;
              if (res && res.shouldBlock && !isOverlayShown && !userDismissedOverlay) {
                triggerKillSwitch(item.label);
              }
            }
          );
          return;
        }
      }
    }
  }

  /**
   * Helper: Smartly detect target brand from DOM / Title / URL
   */
  function getSmartRedirectUrl() {
    const text = (document.title + ' ' + (document.body ? document.body.innerText : '') + ' ' + window.location.href).toLowerCase();
    if (text.includes('toss') || text.includes('토스')) return 'https://toss.im';
    if (text.includes('coupang') || text.includes('쿠팡')) return 'https://www.coupang.com';
    if (text.includes('kakao') || text.includes('카카오')) return 'https://pay.kakao.com';
    if (text.includes('inicis') || text.includes('이니시스')) return 'https://www.inicis.com';
    if (text.includes('kcp') || text.includes('payco') || text.includes('페이코')) return 'https://www.kcp.co.kr';
    if (text.includes('paypal') || text.includes('페이팔')) return 'https://www.paypal.com';
    return 'https://pay.naver.com';
  }

  /**
   * Validate redirect URL scheme to prevent javascript:/data: injection
   */
  function sanitizeRedirectUrl(url) {
    try {
      const parsed = new URL(url);
      if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
        return parsed.href;
      }
    } catch (e) {}
    return 'https://pay.naver.com';
  }

  /**
   * Safely render reason text allowing only <strong> and <br> formatting tags (blocks XSS)
   */
  function renderSafeFormattedText(container, rawHtml) {
    container.textContent = '';
    const parser = new DOMParser();
    const doc = parser.parseFromString(String(rawHtml || ''), 'text/html');

    function appendSafeNodes(sourceNode, targetParent) {
      for (const child of sourceNode.childNodes) {
        if (child.nodeType === Node.TEXT_NODE) {
          targetParent.appendChild(document.createTextNode(child.textContent || ''));
        } else if (child.nodeType === Node.ELEMENT_NODE) {
          const tag = child.tagName.toUpperCase();
          if (tag === 'BR') {
            targetParent.appendChild(document.createElement('br'));
          } else if (tag === 'STRONG' || tag === 'B' || tag === 'CODE') {
            const safeEl = document.createElement(tag === 'CODE' ? 'code' : 'strong');
            appendSafeNodes(child, safeEl);
            targetParent.appendChild(safeEl);
          } else {
            // Strip any unexpected tags while keeping inner text safely
            appendSafeNodes(child, targetParent);
          }
        }
      }
    }

    appendSafeNodes(doc.body, container);
  }

  /**
   * Trigger Kill-Switch Modal Immediately
   */
  function triggerKillSwitch(detectedKeyword) {
    if (isOverlayShown || userDismissedOverlay) return;
    isOverlayShown = true;

    console.warn(`[GetFish Kill-Switch] Sensitive prompt detected: "${detectedKeyword}"`);

    chrome.runtime.sendMessage({
      type: 'KILL_SWITCH_TRIGGERED',
      url: window.location.href,
      keyword: detectedKeyword
    });

    const reason =
      (chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('killSwitchReason', [detectedKeyword])) ||
      `정상적인 온라인 결제창(PG사)에서는 절대로 <strong>'${detectedKeyword}'</strong> 입력을 요구하지 않습니다.<br/>금융 개인정보 통째 탈취를 노리는 <strong>100% 악성 피싱 사이트</strong>입니다. 절대 입력하지 마세요!`;

    const targetUrl = getSmartRedirectUrl();
    const titleText =
      (chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('killSwitchTitle')) ||
      'KILL-SWITCH 발동 (금융정보 탈취 의심)';
    showPhishingModal(titleText, reason, targetUrl);
  }

  /**
   * 2. Scrape Page Metadata & Form Actions and Send to Background
   */
  function analyzePageMetadata() {
    if (isOverlayShown || userDismissedOverlay) return;

    const forms = document.querySelectorAll('form');
    const formActions = [];
    const inputTypes = [];

    forms.forEach((form) => {
      const action = form.getAttribute('action');
      if (action) formActions.push(action);
    });

    document.querySelectorAll('input').forEach((input) => {
      const type = input.getAttribute('type') || input.getAttribute('name') || '';
      if (type) inputTypes.push(type.toLowerCase());
    });

    const payload = {
      url: window.location.href,
      domain: window.location.hostname,
      title: document.title,
      formActions: formActions,
      inputTypes: inputTypes,
      contentSnippet: document.body ? document.body.innerText.substring(0, 1000) : ''
    };

    chrome.runtime.sendMessage({ type: 'ANALYZE_PAGE', data: payload }, (response) => {
      if (chrome.runtime.lastError) {
        console.log('[GetFish] Background worker communication error:', chrome.runtime.lastError.message);
        return;
      }

      if (response && response.status === 'PHISHING') {
        const safeRedirect = sanitizeRedirectUrl(response.redirectUrl || 'https://pay.naver.com');
        if (!isOverlayShown && !userDismissedOverlay) {
          isOverlayShown = true;
          showPhishingModal(
            response.title ||
              ((chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('phishingTitleDefault')) ||
                '피싱 및 사칭 사이트 감지'),
            response.reason ||
              ((chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('phishingReasonDefault')) ||
                '공식 결제 도메인을 사칭하는 유사 도메인 또는 악성 사이트로 판별되었습니다.'),
            safeRedirect
          );
        } else if (response.redirectUrl) {
          const safeBtn = document.getElementById('getfish-btn-safe-redirect');
          if (safeBtn) {
            safeBtn.onclick = () => {
              window.location.href = safeRedirect;
            };
          }
          if (activeModalParams) {
            activeModalParams.redirectUrl = safeRedirect;
          }
        }
      }
    });
  }

  /**
   * 3. Inject XSS-Safe Glassmorphism Warning Modal
   */
  function showPhishingModal(badgeText, reasonText, redirectUrl) {
    const safeRedirect = sanitizeRedirectUrl(redirectUrl);
    activeModalParams = { badgeText, reasonText, redirectUrl: safeRedirect };

    const existing = document.getElementById('getfish-killswitch-overlay');
    if (existing) existing.remove();

    const overlay = document.createElement('div');
    overlay.id = 'getfish-killswitch-overlay';

    const modalTitle =
      (chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('modalTitle')) || '결제를 즉시 중단하세요!';
    const modalReasonHeader =
      (chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('modalReasonHeader')) || '⚠️ 위험 탐지 사유';
    const modalBtnSafe =
      (chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('modalBtnSafe')) ||
      '🛡️ 안전한 공식 웹사이트로 이동하기';
    const modalBtnIgnore =
      (chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('modalBtnIgnore')) ||
      '위험을 감수하고 닫기 (권장하지 않음)';

    const card = document.createElement('div');
    card.className = 'getfish-modal-card';

    const iconWrapper = document.createElement('div');
    iconWrapper.className = 'getfish-icon-wrapper';
    const iconText = document.createElement('span');
    iconText.className = 'getfish-icon-text';
    iconText.textContent = '🚨';
    iconWrapper.appendChild(iconText);

    const badge = document.createElement('div');
    badge.className = 'getfish-badge';
    badge.textContent = String(badgeText || '');

    const title = document.createElement('h2');
    title.className = 'getfish-title';
    title.textContent = modalTitle;

    const reasonBox = document.createElement('div');
    reasonBox.className = 'getfish-reason-box';

    const reasonTitle = document.createElement('div');
    reasonTitle.className = 'getfish-reason-title';
    const warnIcon = document.createElement('span');
    warnIcon.textContent = '⚠️';
    reasonTitle.appendChild(warnIcon);
    reasonTitle.appendChild(document.createTextNode(' ' + modalReasonHeader.replace('⚠️ ', '')));

    const reasonParagraph = document.createElement('p');
    reasonParagraph.className = 'getfish-reason-text';
    renderSafeFormattedText(reasonParagraph, reasonText);

    reasonBox.appendChild(reasonTitle);
    reasonBox.appendChild(reasonParagraph);

    const btnGroup = document.createElement('div');
    btnGroup.className = 'getfish-btn-group';

    const safeBtn = document.createElement('button');
    safeBtn.id = 'getfish-btn-safe-redirect';
    safeBtn.className = 'getfish-btn-safe';
    const shieldSpan = document.createElement('span');
    shieldSpan.textContent = '🛡️';
    safeBtn.appendChild(shieldSpan);
    safeBtn.appendChild(document.createTextNode(' ' + modalBtnSafe.replace('🛡️ ', '')));
    safeBtn.onclick = () => {
      window.location.href = safeRedirect;
    };

    const ignoreBtn = document.createElement('button');
    ignoreBtn.id = 'getfish-btn-close-ignore';
    ignoreBtn.className = 'getfish-btn-ignore';
    ignoreBtn.textContent = modalBtnIgnore;
    ignoreBtn.addEventListener('click', () => {
      userDismissedOverlay = true;
      overlay.style.opacity = '0';
      setTimeout(() => {
        overlay.remove();
        if (document.body) document.body.style.overflow = '';
      }, 300);
    });

    btnGroup.appendChild(safeBtn);
    btnGroup.appendChild(ignoreBtn);

    card.appendChild(iconWrapper);
    card.appendChild(badge);
    card.appendChild(title);
    card.appendChild(reasonBox);
    card.appendChild(btnGroup);
    overlay.appendChild(card);

    document.documentElement.appendChild(overlay);
    if (document.body) {
      document.body.style.overflow = 'hidden';
    }
  }

  /**
   * Listen for commands from Background Worker
   */
  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.type === 'SHOW_BLOCK_MODAL') {
      if (!isOverlayShown && !userDismissedOverlay) {
        isOverlayShown = true;
        showPhishingModal(
          message.badgeText ||
            ((chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('statusTitleDanger')) ||
              '피싱 사이트 차단됨'),
          message.reason ||
            ((chrome.i18n && chrome.i18n.getMessage && chrome.i18n.getMessage('phishingReasonDefault')) ||
              '백엔드 검증 엔진에서 고위험 피싱 사이트로 판정하였습니다.'),
          message.redirectUrl || 'https://pay.naver.com'
        );
      }
      sendResponse({ success: true });
    }
  });

  // Run immediately on load
  checkKillSwitch();
  analyzePageMetadata();

  // Watch for dynamic DOM changes (debounced) & guard overlay against malicious removal
  const observer = new MutationObserver(() => {
    if (isOverlayShown && !userDismissedOverlay && activeModalParams) {
      if (!document.getElementById('getfish-killswitch-overlay')) {
        showPhishingModal(
          activeModalParams.badgeText,
          activeModalParams.reasonText,
          activeModalParams.redirectUrl
        );
      }
      return;
    }

    if (mutationDebounceTimer) clearTimeout(mutationDebounceTimer);
    mutationDebounceTimer = setTimeout(() => {
      checkKillSwitch();
    }, 200);
  });

  if (document.documentElement) {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  } else {
    window.addEventListener('DOMContentLoaded', () => {
      observer.observe(document.documentElement, { childList: true, subtree: true });
    });
  }
})();
