# 🇰🇷 [한국어 버전] Chrome 웹스토어 & 프로젝트 소개서

## 🎣 GetFish: 실시간 피싱·사칭 도메인 차단 솔루션 (v1.1.3)
**"신종 오타 도메인부터 시각적 위장(Homograph) 사이트, 가짜 결제창까지 — 하이브리드 탐지 엔진으로 즉시 차단합니다!"**

---

### 🔥 왜 GetFish를 꼭 설치해야 할까요? (4대 핵심 이유)

1. **🛡️ 신종 사칭(Zero-Day) & 시각적 위장 도메인 정밀 차단**
   * **문제점:** 기존 백신은 이미 피해 신고가 끝난 과거 사이트만 막을 수 있습니다. 공격자들은 방금 만든 오타 도메인(`naevr.com`, `toss-pay-auth.kr`), 숫자 치환(`paypa1.com`, `c0upang.com`), 키릴 문자 위장(`nаver.com`), 서브도메인 은닉(`naver.com.evil.xyz`)으로 보안망을 우회합니다.
   * **해결책:** GetFish는 **도메인 정규화(Punycode·Homograph·Leet 스켈레톤) + Combo-Squatting + Damerau-Levenshtein 유사도 분석 엔진**을 탑재해, DB에 없는 신종 사칭 사이트까지 접속 즉시 정확하게 탐지합니다.

2. **⚡️ 금융 사기 최후의 방어선, '실시간 Kill-Switch'**
   * **문제점:** 사용자가 가짜 결제창에 속아 주민등록번호나 카드 비밀번호 전체를 입력하는 순간 치명적인 금융 피해가 발생합니다.
   * **해결책:** 정상 PG사·결제창에서 절대 요구하지 않는 **주민등록번호, 카드 비밀번호, 계좌 비밀번호, 보안카드, Card PIN/SSN(한·영 12종)** 입력 폼이 감지되면 즉시 화면을 차단합니다. 띄어쓰기·제로폭 문자 난독화 우회까지 무력화하며, 악성 스크립트가 경고창을 임의로 삭제해도 자동으로 복구합니다.

3. **🔄 안전한 공식 사이트로 원클릭 대피 (Safe Redirect)**
   * **문제점:** 위험 사이트를 차단하기만 하면 사용자는 "그럼 내 진짜 주문이나 결제는 어디서 확인하지?"라며 혼란스러워집니다.
   * **해결책:** 사칭당한 국내외 17개 주요 브랜드(네이버페이, 토스, 카카오페이, 쿠팡, 이니시스, PayPal, Amazon, Apple, Chase 등)를 자동 식별하여, 스킴 검증을 거친 **진짜 공식 안전 웹사이트(`https://pay.naver.com`, `https://toss.im` 등)**로 바로 이동시켜 줍니다.

4. **👥 가족까지 지켜주는 '크라우드소싱 집단 방호' & 웹 실시간 테스트**
   * 복잡한 설정 없이 크롬에 추가하기만 하면 즉시 작동하며, 한국어/영어 다국어를 자동 지원합니다.
   * 팝업에서 **[🚨 의심 사이트 제보하기]** 클릭 한 번으로 클라우드 감시 서버(`https://getfish.onrender.com`)에 접수되며, 관리자 2단계 검수 후 블랙리스트 DB에 반영됩니다.

---

### 🛠️ 5대 핵심 기능 (Key Features)

* **🚨 4단계 하이브리드 탐지 엔진 (`v1.1.3-hybrid`):**
  1. **엄격한 도메인 경계 화이트리스트 검증** (191개 검증 공식 도메인, 접미사·공용 호스팅 우회 원천 차단)
  2. **실시간 블랙리스트 즉시 차단** (62개 악성 피싱 도메인)
  3. **Homograph·Leet 정규화 & Combo-Squatting & Damerau-Levenshtein 오타 분석** (`tldextract` 기반 등록 도메인 추출)
  4. **다중 신호 가중치 리스크 스코어링** (브랜드 사칭, 텔레그램/디스코드 웹훅 및 외부 IP 폼 유출 탐지, 고위험 TLD, 평문 HTTP 결제창 복합 분석)
* **🛡️ 우회 방지 Kill-Switch:** `MutationObserver`(200ms 디바운스) 기반 동적 결제 폼 감시 및 난독화 텍스트 정규화 탐지
* **🎨 XSS 방어 글래스모피즘 경고 오버레이:** 안전한 DOM 렌더링과 변조 복구 기능이 적용된 프리미엄 다크 글래스 경고 모달
* **🟢 실시간 탭 상태 대시보드 & 오프라인 폴백:** 팝업에서 현재 탭의 안전 상태(🟢 안전 / 🟡 검증 중 / 🔴 위험)와 누적 차단 횟수를 확인하며, 서버 오프라인 시에도 로컬 보호 기능 유지
* **📡 공식 웹 대시보드 & 제보 파이프라인:** `https://getfish.onrender.com`에서 설치 없이 URL 실시간 피싱 테스트 및 제보 대기열(`/reports`) 확인 가능

---
---

# 🇺🇸 [English Version] Chrome Web Store & Project Description

## 🎣 GetFish: Real-Time Zero-Day Phishing & Brand Fraud Shield (v1.1.3)
**"Blocking typosquatting, homograph spoofing, and credential-harvesting checkout pages in real time—before you enter a single digit!"**

---

### 🔥 Why You Need GetFish (4 Key Reasons)

1. **🛡️ Zero-Day Typosquatting & Homograph Defense**
   * **The Problem:** Traditional filters only block previously reported domains. Attackers routinely evade them using freshly registered typos (`naevr.com`, `amzaon.com`), leet-speak substitutions (`paypa1.com`, `c0upang.com`), Cyrillic homoglyphs (`nаver.com`), or subdomain spoofing (`naver.com.evil.xyz`).
   * **The Solution:** Powered by our **Hybrid Domain Normalization Engine** (Punycode/IDNA decoding, Homograph/Leet confusable skeletons, `tldextract` registrable domain extraction, Combo-Squatting detection, and Damerau-Levenshtein similarity), GetFish catches zero-day impersonation domains immediately upon page load.

2. **⚡️ Last-Line Financial Kill-Switch**
   * **The Problem:** The most severe financial losses occur when users type full Social Security / Resident Registration Numbers, complete card PINs, or security card codes into fake checkout pages.
   * **The Solution:** Our debounced DOM-scanning engine detects 12 Korean & English high-risk credential prompts—even when obfuscated with extra spaces or zero-width characters—and triggers an immediate, tamper-resistant warning overlay to freeze malicious forms.

3. **🔄 Smart Safe Redirect to Verified Official Portals**
   * **The Problem:** Simply blocking a suspicious page leaves users unsure where to safely check their real orders or payments.
   * **The Solution:** GetFish automatically identifies the impersonated brand across 17 major global & Korean services (PayPal, Amazon, Apple, Stripe, Chase, Naver Pay, Toss, Coupang, Kakao Pay, etc.) and provides a verified `https://` one-click redirect to the **official portal**.

4. **👥 Crowd-Sourced Threat Reporting & Live Web Tester**
   * Works out of the box with zero configuration and automatic English/Korean localization (`chrome.i18n`).
   * Spot a suspicious page? Click **[🚨 Report Suspicious Site]** in the popup to submit it directly to our cloud threat queue (`https://getfish.onrender.com/reports`) for human-in-the-loop verification and blacklist updates.

---

### 🛠️ 5 Key Features

* **🚨 4-Stage Hybrid Detection Engine (`v1.1.3-hybrid`):**
  1. **Strict Domain-Boundary Whitelist** (191 verified official domains; blocks suffix & shared-hosting bypasses)
  2. **Instant Blacklist Blocking** (62 confirmed phishing domains)
  3. **Homograph/Leet Skeleton Normalization, Combo-Squatting & Damerau-Levenshtein Typosquatting Analysis**
  4. **Weighted Multi-Signal Risk Scoring** (brand impersonation, form exfiltration to Telegram/Discord webhooks or external IPs, high-abuse TLDs, and plain HTTP checkout alerts)
* **🛡️ Obfuscation-Resistant Kill-Switch:** Real-time `MutationObserver` surveillance (200ms debounced) for SPA and dynamically injected payment forms
* **🎨 XSS-Safe Glassmorphism Overlay:** Built with safe DOM construction, `https://` redirect validation, and automatic re-injection if page scripts attempt to remove the warning modal
* **🟢 Live Tab Status Popup & Local Fallback:** View active tab security status (🟢 Safe / 🟡 Inspecting / 🔴 Blocked) and lifetime block count, with resilient local protection even when the backend is offline
* **📡 Cloud Dashboard & Reporting Pipeline:** Test suspicious URLs live and track crowd-sourced reports at `https://getfish.onrender.com`
