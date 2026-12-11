# 🎣 GetFish: 온라인 결제 피싱 및 사칭 사이트 차단 솔루션
**"안전한 결제의 시작, 가짜 사이트를 낚아채다(Get Fish)"**

---

## 1. 프로젝트 개요 (Overview)
- **프로젝트명:** GetFish (겟피쉬)
- **현재 버전:** `v1.1.3` (Backend Engine `v1.1.3-hybrid` / Chrome Extension Manifest V3)
- **공식 웹 대시보드:** https://getfish.onrender.com
- **한 줄 요약:** 온라인 결제·쇼핑 시 사칭 도메인(Typosquatting·Homograph)과 민감 금융정보 탈취를 실시간으로 차단하고, 검증된 공식 사이트로 안전하게 안내하는 Chrome 보안 확장 프로그램
- **개발 동기 및 배경:**
  - 네이버페이, 쿠팡, 토스페이먼츠, 카카오페이, PG사(이니시스, KCP 등) 및 글로벌 결제·금융 플랫폼(PayPal, Amazon, Apple, Chase 등)을 사칭한 가짜 결제/쇼핑몰 피싱이 급증하고 있음.
  - 기존 백신이나 정적 블랙리스트만으로는 신규 생성 사칭 도메인(Zero-Day Phishing), 정교한 오타 도메인(`naevr.com`), 치환·동형이자 위장(`paypa1.com`, `c0upang.com`, 키릴 문자 `nаver.com`), 서브도메인 위장(`naver.com.evil.xyz`)을 즉각 차단하는 데 한계가 있음.
  - 사용자가 결제 정보(카드 비밀번호, 주민등록번호 등)를 입력하는 순간을 브라우저 단에서 선제 차단하고, **"검증된 진짜 공식 사이트로 리다이렉트"** 해주는 실질적 보호 장치가 필요함.

---

## 2. 목표 및 핵심 타겟 (Goal & Target)
- **핵심 목표:**
  - **실시간 피싱 감지 ➔ XSS 방어 경고 오버레이 차단 ➔ 공식 사이트 안전 리다이렉트** 엔드투엔드(End-to-End) 방어 파이프라인 구축 및 프로덕션 운영
  - 화이트리스트 우회 차단, 도메인 정규화(Homograph/Leet), 다중 신호 가중치 스코어링, 자동화 보안 회귀 테스트를 갖춘 실무 수준의 탐지 엔진 완성
- **주요 타겟 사용자:**
  - 온라인 쇼핑몰 및 간편결제를 자주 이용하는 일반 소비자
  - 부모님, 고령층 등 디지털 피싱·스미싱 사기에 노출되기 쉬운 사용자

---

## 3. 주요 기능 정의 (Features)

### 📌 프로덕션 구현 범위 (v1.1.3 기준)
1. **기능 A: 4단계 하이브리드 피싱 탐지 엔진 (`backend/engine/detector.py`)**
   - **1단계 — 엄격한 도메인 경계 기반 화이트리스트 검증 (191개 공식 도메인):**
     - `host == target or host.endswith("." + target)`의 엄격한 경계 매칭으로 `evilnaver.com`, `inicis-phishing.xyz`, `naver.com.evil.xyz` 같은 접미사·부분문자열 우회를 원천 차단
     - `onrender.com`, `vercel.app`, `netlify.app`, `github.io` 등 피싱 악용 위험이 높은 공용 호스팅 와일드카드를 제거하고 `getfish.onrender.com` 등 검증된 공식 호스트만 허용
   - **2단계 — 엄격한 도메인 경계 기반 블랙리스트 즉시 차단 (62개 악성 도메인):**
     - KISA 보호나라·금융업계 패턴 및 크라우드소싱으로 등록된 악성 피싱 도메인 및 하위 도메인 매칭 시 즉시 차단(100점)
   - **3단계 — 도메인 정규화·Homograph·Typosquatting 정밀 분석 (국내외 17개 보호 브랜드):**
     - **eTLD+1 / SLD 추출 (`tldextract` 오프라인 PSL + 다중 서픽스 폴백):** `pay.secure.naevr.com`처럼 서브도메인을 붙여도 등록 도메인(`naevr.com`)과 SLD(`naevr`)를 직접 분석
     - **Punycode(IDNA) 디코딩 & Homograph/Leet 스켈레톤 정규화:** 키릴·그리스 유사 문자(`nаver.com`), 숫자·기호 치환(`paypa1.com`, `c0upang.com`, `str1pe.com`), 다문자 시각 위장(`rn→m`, `vv→w`) 및 유사 TLD 사칭(`naver.xyz`) 탐지
     - **토큰 경계 기반 Combo-Squatting & Damerau-Levenshtein 분석:** `evilnaver.com`, `chaselogin.com`, `appleverify.com`, `tosscert.com`, `amzaon.com` 등은 정확히 차단하되, `purchase.com`·`pineapple.com`·`boss.com` 등 일반 정상 도메인의 오탐 방지
   - **4단계 — 다중 신호 가중치 리스크 스코어링 (0~100점, 임계치 70+ 차단):**
     - 비공식 도메인의 페이지 제목·본문(최대 1,000자) 내 브랜드 사칭 키워드 가점
     - **`<form action>` URL 호스트 정밀 파싱 (`urlparse`):** 쿼리스트링 우회(`?ref=pay.naver.com`)를 무력화하고, 텔레그램/디스코드 웹훅(`api.telegram.org`, `discord.com` 등, +65점), 외부 IP 주소(+50점), 제3자 비인가 도메인(+35점) 전송을 탐지
     - **구조적 휴리스틱 신호:** IP 직접 접속(+35), Punycode/IDN(+30), 평문 HTTP 결제·인증 요청(+25), 고위험 TLD(`.top`, `.xyz`, `.pe.hu` 등, +20), 과도한 서브도메인·하이픈(+15) 등을 종합 합산

2. **기능 B: 클라이언트 Kill-Switch & 안전 차단 오버레이 (`extension/content.js`)**
   - **입력 필드 종속 실시간 감시:** 페이지에 실제 `<input>` 필드가 있을 때만 동작하여 뉴스·블로그 오탐을 방지하며, `MutationObserver`(200ms 디바운스)로 SPA 및 동적 결제 폼까지 감시
   - **난독화 우회 방지 정규화:** NFKC 정규화 및 제로폭 문자(`\u200B-\u200D\uFEFF`)·공백 제거를 적용해 `"주 민 등 록 번 호"` 같은 변형 우회까지 차단 (한국어·영어 12종 민감 키워드: 주민등록번호, 카드/계좌 비밀번호, 공동인증서 암호, CVC 전체, 보안카드, Social Security Number, Card PIN, ATM PIN, Security Card)
   - **사전 화이트리스트 검증 (`VERIFY_KILL_SWITCH`):** 백그라운드 워커에서 엄격한 화이트리스트 매칭으로 정부·공공기관(`gov.kr`, `go.kr`) 및 PASS 본인인증 등 공식 사이트 오탐 방지
   - **XSS 방어 & 변조 복구 오버레이:** `innerHTML` 직접 주입 대신 `textContent`와 안전 태그 화이트리스트 파서(`<strong>`, `<br>`, `<code>`)로 DOM XSS를 방지하고, `https://` 스킴 검증 기반 Safe Redirect와 악성 스크립트에 의한 모달 삭제 시 자동 재주입 복구 기능 제공

3. **기능 C: 다국어 팝업 상태바 & 크라우드소싱 제보 파이프라인 (`popup.js`, `/reports`)**
   - **현재 활성 탭 실시간 동기화 & 다국어(`chrome.i18n`) 지원:** 한국어/영어 자동 전환, 현재 탭 안전 상태(🟢 안전 / 🟡 검증 중 / 🔴 위험) 및 누적 차단 통계(`chrome.storage.local`) 표시, 서버 오프라인 시 로컬 검증 폴백
   - **크라우드소싱 제보 (`POST /api/report`) & 실시간 대시보드 (`/reports`):** 팝업에서 원클릭으로 의심 사이트 제보 시 영구 대기열(`reports.json`)에 기록되며, `/reports` 대시보드에서 검색·필터·30초 자동 폴링·도메인 복사 제공
   - **블랙리스트 자동 동기화 & 관리자 2단계 검수(Human-in-the-Loop):** `GET /api/reports`가 `blacklist.json`과 엄격한 도메인 경계 매칭으로 교차 대조하여 검수 완료 도메인을 자동으로 `blocked` 상태로 반영

4. **기능 D: 보안 회귀 테스트 스위트 (`backend/tests/test_detector.py`)**
   - 화이트리스트 우회 차단, 공용 호스팅 차단, 쿼리스트링 우회 차단, Punycode/키릴 Homograph, Leet/Combo-Squatting, 텔레그램 웹훅·IP 결제창, 공식 도메인 및 일반 무관 도메인 오탐 방지까지 **11개 자동화 단위 테스트** 상시 검증

### 📌 향후 고도화 로드맵 (Backlog / Phase 2)
- **RDAP 도메인 생성일 검증 & 서버 사이드 Threat Intel 프록시:** 생성 30일 이내 신생 도메인 가중치 부여 및 Google Safe Browsing / PhishTank / OpenPhish API의 백엔드 비동기 프록시·TTL 캐싱 연동
- **확장 프로그램 동적 리스트 동기화 (`chrome.alarms`):** 스토어 재배포 없이 백엔드 최신 화이트/블랙리스트를 주기적으로 로컬 동기화
- **영구 DB 전환:** `reports.json`을 SQLite/PostgreSQL로 전환하여 동시성 안정성 및 Render 재배포 영속성 확보
- **모바일 플랫폼 확장 & AI 비전 사칭 탐지:** Safari Web Extension(iOS), URL 검사 모바일 앱(Android), 파비콘/로고 시각 유사도(pHash) 분석

---

## 4. 기술 스택 및 아키텍처 (Tech Stack)

```mermaid
graph TD
    subgraph Client ["Chrome Extension (Manifest V3 - v1.1.3)"]
        CS["Content Script<br/>(Kill-Switch 정규화, Debounced Observer, XSS-Safe Modal)"]
        BG["Background Service Worker<br/>(엄격한 도메인 경계 화이트/블랙리스트 & 로컬 폴백)"]
        PU["Popup UI<br/>(활성 탭 상태바, i18n, 원클릭 제보)"]
    end

    subgraph Backend ["Python FastAPI Server (Render Cloud)"]
        API["FastAPI + Uvicorn + Pydantic v2<br/>(REST API & Swagger /docs)"]
        Engine["4-Step Hybrid Detection Engine<br/>(tldextract, Punycode/Homograph, Damerau-Levenshtein, Weighted Risk)"]
        Dash["Web Dashboard (/ & /reports)<br/>(실시간 URL 테스트 & 제보 대기열 UI)"]
    end

    subgraph Storage ["Data Storage"]
        DB[("JSON Data Store<br/>(191 Whitelist / 62 Blacklist / 17 Brands)")]
        Reports[("reports.json<br/>(의심 사이트 제보 큐)")]
    end

    subgraph Action ["Protection Actions (차단 및 보호 조치)"]
        Safe["🟢 안전<br/>(정상 결제 진행)"]
        Block["🚨 즉시 차단<br/>(변조 복구 Glassmorphism 경고 모달)"]
        Redirect["🛡️ 공식 사이트 이동<br/>(HTTPS 검증 Safe Redirect)"]
    end

    CS -->|"0-A. DOM 입력 필드 정규화 검사"| CS
    CS -->|"0-B. Kill-Switch 사전 검증 (VERIFY_KILL_SWITCH)"| BG
    BG -->|"0-C. 공식 도메인 통과 / 비인가 즉시 차단"| Block
    CS -->|"1. URL / DOM / Form Action 메타데이터 전송"| BG
    BG -->|"2-A. 로컬 화이트리스트 일치"| Safe
    BG -->|"2-B. 로컬 블랙리스트 일치"| Block
    BG -->|"2-C. 미확인 도메인 분석 요청 (POST /api/analyze)"| API
    API -->|"3. 정규화·유사도·다중 신호 스코어링"| Engine
    Engine <-->|"4. 브랜드/도메인 데이터 조회"| DB
    API -->|"5. 위험도 점수(0~100) & 공식 URL 반환"| BG
    BG -->|"6. 피싱 판정 시 차단"| Block
    Block -->|"7. 안전 이동 클릭"| Redirect

    PU -->|"8. 의심 사이트 제보 (POST /api/report)"| API
    API -->|"9. 제보 대기열 저장"| Reports
    Dash <-->|"10. 제보 조회 & 블랙리스트 교차 대조"| Reports
```

- **Frontend (Chrome Extension):**
  - **Manifest V3:** `background.js` (Service Worker), `content.js`, `popup/popup.js`, `_locales/` (`ko`/`en` `chrome.i18n`)
  - **UI/Styling:** Vanilla HTML/JS + Vanilla CSS (Glassmorphism Red Alert Overlay, XSS-safe DOM 생성, 오버레이 변조 복구)
- **Backend (API Server):**
  - **Language & Framework:** Python 3.10+, **FastAPI**, **Uvicorn**, **Pydantic v2**
  - **Detection Libraries:** **RapidFuzz** (`DamerauLevenshtein`, `fuzz.ratio`), **tldextract** (오프라인 PSL + 내장 다중 서픽스 폴백), Python 표준 라이브러리(`urllib.parse`, `ipaddress`, `unicodedata`, `idna`)
  - **Endpoints:**
    - `GET /` : 공식 홈페이지 및 실시간 피싱 URL 라이브 테스트
    - `GET /reports` : 의심 피싱 사이트 제보 대기열 대시보드
    - `GET /docs` : Swagger UI 자동 API 문서
    - `POST /api/analyze` : 4단계 하이브리드 실시간 피싱 검증
    - `POST /api/report` / `GET /api/reports` : 크라우드소싱 제보 접수 및 블랙리스트 자동 대조 대기열 조회
    - `GET /api/stats` : 탐지 엔진 버전(`v1.1.3-hybrid`) 및 실시간 통계 조회
- **Infra & Automation:**
  - **Cloud Hosting:** Render (`https://getfish.onrender.com`, GitHub `main` 브랜치 연동 자동 배포)
  - **Local Runner & Testing:** `run.sh` (macOS/Linux), `run.ps1` (PowerShell), `unittest` 보안 회귀 테스트 (`backend/tests/test_detector.py`)

---

## 5. 화면 및 서비스 흐름 (UX/UI Flow)

### 🌊 User Flow (사용자 흐름)
1. **[결제/쇼핑 사이트 접속]**: 사용자가 결제·쇼핑·로그인 페이지에 접근
2. **[실시간 다층 검증]**:
   - 로컬 Kill-Switch가 민감 금융정보 입력 유도 여부를 즉시 감시(난독화 정규화 포함)
   - 백그라운드 워커가 엄격한 도메인 경계로 로컬 화이트/블랙리스트 1차 판별
   - 미확인 도메인은 FastAPI 백엔드(`v1.1.3-hybrid`)로 비동기 전송하여 Homograph·Typosquatting·다중 신호 리스크 스코어링 수행
3. **[차단 및 보호 조치 (Intervention)]**:
   - 피싱 판정 시 브라우저 전체에 **XSS 방어 Glassmorphism 경고 모달** 표시 및 스크롤 차단
   - 악성 스크립트가 모달을 강제 제거하려 해도 `MutationObserver`가 즉시 복구
4. **[안전 리다이렉트 (Safe Redirect)]**:
   - **[🛡️ 안전한 공식 웹사이트로 이동하기]** 클릭 시 `https://` 스킴 검증을 거친 공식 브랜드 메인 사이트(`https://pay.naver.com`, `https://toss.im`, `https://www.paypal.com` 등)로 안전 이동
5. **[크라우드소싱 제보 및 대시보드 모니터링]**:
   - 팝업에서 **[🚨 의심 사이트 제보하기]** 클릭 시 `/api/report`로 즉시 접수되며, `/reports` 대시보드에서 실시간 조회 및 블랙리스트 반영 시 `🔴 차단 완료` 자동 동기화

---

## 6. 개발 및 버전 배포 현황 (Current Status: v1.1.3 출시)

| 버전 | 배포 일자 | 핵심 업데이트 내역 | 배포 상태 |
| :--- | :--- | :--- | :--- |
| **v1.0.0** | 2026-07-06 | Chrome Web Store 최초 출시 (Manifest V3, 4단계 하이브리드 엔진, Kill-Switch) | 웹스토어 출시 완료 |
| **v1.0.1** | 2026-07-08 | 백엔드 API 버전 동기화 및 Kill-Switch 로직 폴리싱 | 클라우드 배포 완료 |
| **v1.0.2** | 2026-07-09 | 글래스모피즘 제보 대시보드(`/reports`) 런칭 및 `blocked` 자동 동기화 적용 | 프로덕션 배포 완료 |
| **v1.0.3** | 2026-07-10 | 정부·공공기관(`go.kr`) 및 PASS 5대 본인인증 도메인 화이트리스트 확장 | 프로덕션 배포 완료 |
| **v1.1.0** | 2026-07-25 | 결제·철도(Korail/SRT)·PG 화이트리스트 확장, 야놀자·글로벌 브랜드(17개) 확대, 다국어(`ko`/`en`) 적용 | 프로덕션 배포 완료 |
| **v1.1.1** | 2026-08-04 | 주요 글로벌·국내 인기 사이트 화이트리스트 확대 및 Ko-fi 후원 버튼 추가 | 프로덕션 배포 완료 |
| **v1.1.2** | 2026-08-05 | 팝업 UI 너비 렌더링 버그 수정 및 국내 정상 쇼핑몰 화이트리스트 추가 | 프로덕션 배포 완료 |
| **v1.1.3** | **2026-12-10** | **[최신 보안 고도화 릴리즈]**<br/>• 화이트/블랙리스트 엄격한 도메인 경계 매칭 적용 및 공용 호스팅 와일드카드 제거(191개 정제)<br/>• `tldextract` SLD 추출, Punycode/Homograph/Leet 스켈레톤 정규화, Combo-Squatting·Damerau-Levenshtein 도입<br/>• 다중 신호 가중치 리스크 스코어링(텔레그램/디스코드 웹훅·IP·고위험 TLD·평문 HTTP) 적용<br/>• Kill-Switch 난독화 정규화·200ms 디바운스·XSS 방어 DOM 렌더링·오버레이 변조 복구<br/>• 보안 회귀 테스트 스위트(11개) 구축 및 `getfish_extension_v1.1.3.zip` 패키징 완료 | **GitHub `main` 푸시 & v1.1.3 패키징 완료** |

> 💡 **[중요 안내] 로컬 데모 HTML(`file://`) 시연 시 주의사항**
> * 크롬 웹스토어에서 정식 다운로드한 확장 프로그램은 보안 정책상 로컬 컴퓨터 파일(`file://.../naver_pay_phishing.html`)에 대한 접근이 기본 차단(`OFF`)됩니다.
> * 실제 인터넷 사이트(`http://`, `https://`)에서는 별도 설정 없이 즉시 작동하며, **로컬 데모 HTML 파일**로 테스트할 때만 `chrome://extensions` ➔ GetFish **[세부정보]** ➔ **[파일 URL에 대한 액세스 허용]을 ON**으로 켜야 작동합니다.

---

## 7. 개발 일정 (Timeline: 초기 MVP 구축 이력)

| 주차 | 기간 | 핵심 목표 및 완료 태스크 |
| :--- | :--- | :--- |
| **1주차** | 7/06 ~ 7/12 | **기획 구체화 및 환경 세팅**<br/>• 프로젝트 계획서 확정 및 아키텍처 설계<br/>• Chrome Extension Manifest V3 기본 구조 및 FastAPI 백엔드 구축 |
| **2주차** | 7/13 ~ 7/26 | **핵심 엔진 & 기능 구현**<br/>• Python 도메인 유사도 분석 엔진 및 REST API 구현<br/>• 국내외 브랜드·화이트리스트·블랙리스트 데이터셋 구축 및 다국어(`ko`/`en`) 적용 |
| **3주차** | 7/27 ~ 8/05 | **통합, UI 폴리싱 및 웹스토어 릴리즈**<br/>• Frontend ↔ Backend 실시간 연동, `/reports` 대시보드, 모의 피싱 데모 페이지 제작<br/>• Chrome Web Store 패키징 및 Render 클라우드 배포 (`v1.1.0` ~ `v1.1.2`) |
| **4주차+** | 8/06 ~ 12/11 | **보안 감사, 엔진 고도화 및 v1.1.3 릴리즈**<br/>• 화이트리스트 우회 취약점 패치, Homograph/Combo-Squatting 및 가중치 리스크 엔진 리팩토링<br/>• XSS 방어·오버레이 복구 적용, 자동화 보안 회귀 테스트 구축 및 정책/소개 문서 최신화 |

---

## 8. 성공 지표 (KPI) 및 검증 기준
- **보안 및 탐지 정확도:**
  - 주요 간편결제·금융·쇼핑몰(국내외 17개 브랜드) 사칭 도메인(오타, Homograph, Leet, 서브도메인 위장, Combo-Squatting) 차단 검증 완료
  - 화이트리스트 접미사/공용 호스팅/쿼리스트링 우회 **0건** (자동화 회귀 테스트 `test_detector.py` 11/11 통과)
  - 일반 정상 사이트(`purchase.com`, `pineapple.com`, `boss.com`, 일반 블로그 등) 오탐 방지 검증
- **성능 및 운영 안정성:**
  - 백엔드 단일 탐지 연산 응답 속도 수 ms 수준 (로컬 화이트리스트는 서버 왕복 없이 즉시 통과)
  - 백엔드 오프라인/지연 시에도 클라이언트 로컬 리스트 + Kill-Switch 폴백 보호 유지
