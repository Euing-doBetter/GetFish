"""
GetFish 4-Step Hybrid Phishing Detection Engine (Precision-Tuned v2.1)
1. Strict Whitelist Check (Exact / Subdomain Boundary)
2. Strict Blacklist Check (Exact / Subdomain Boundary)
3. Normalized Domain & Typosquatting Analysis:
   - High-Confidence Immediate Block:
     * Punycode / Cyrillic / Greek Homograph spoofing (e.g., nаver.com)
     * Leet digit/symbol spoofing (e.g., paypa1.com, c0upang.com, str1pe.com)
     * Subdomain spoofing embedding an official domain (e.g., naver.com.evil.xyz)
     * Brand + Phishing Affix combo-squatting (e.g., toss-pay-auth.kr, appleverify.com)
     * Adjacent character transposition typosquatting (e.g., naevr.com, amzaon.com)
     * Distinctive non-English brand squatting (e.g., naver.xyz, evilnaver.com)
   - Corroboration-Required Signals (passed to Step 4 to eliminate dictionary-word false positives):
     * Single-character substitution typos on normal TLDs (e.g., apply.com, never.com, stride.com, phase.com)
     * Generic English brand words without phishing affixes (e.g., green-apple.com, coin-toss.io)
4. Weighted Multi-Signal Risk Scoring (3-Tier: SAFE < 50 / WARNING 50-74 / DANGER >= 75):
   - Distinguishes site-identity impersonation (title) from legitimate payment-method mentions (body)
   - Strict URL host parsing for form exfiltration (Telegram/Discord webhooks, IP targets, 3rd-party hosts)
   - Structural heuristics (High-Abuse TLDs, IDN, Raw IP, Excessive Subdomains/Hyphens, Plain HTTP)
"""

import html
import ipaddress
import json
import os
import re
import unicodedata
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from rapidfuzz import fuzz
from rapidfuzz.distance import DamerauLevenshtein, Levenshtein

try:
    import tldextract

    _TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
except ImportError:
    _TLD_EXTRACTOR = None


# Common multi-part public suffixes for offline fallback when tldextract is unavailable
_MULTI_PART_SUFFIXES = frozenset({
    "co.kr", "go.kr", "gov.kr", "or.kr", "ne.kr", "re.kr", "pe.kr", "ac.kr", "mil.kr", "hs.kr", "ms.kr", "es.kr",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "com.au", "net.au", "org.au", "gov.au",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.tw", "org.tw", "gov.tw", "com.hk", "com.sg", "com.br", "co.in",
    "pe.hu", "esy.es", "hol.es", "comuf.com",
})

# High-abuse TLDs commonly observed in phishing / smishing campaigns
_HIGH_ABUSE_TLDS = frozenset({
    "top", "xyz", "click", "tk", "ml", "ga", "cf", "gq", "buzz", "loan",
    "work", "cam", "icu", "monster", "rest", "fit", "cfd", "sbs",
    "pe.hu", "esy.es", "hol.es",
})

# Known attacker exfiltration / webhook endpoints used to steal form submissions
_EXFILTRATION_HOSTS = (
    "api.telegram.org",
    "discord.com",
    "discordapp.com",
    "hooks.slack.com",
    "webhook.site",
    "pipedream.net",
    "requestbin.net",
    "ngrok.io",
    "ngrok-free.app",
)

# Cyrillic / Greek / Unicode homoglyphs mapped to Latin ASCII equivalents
_HOMOGLYPH_MAP = str.maketrans({
    # Cyrillic lowercase
    "\u0430": "a",  # а
    "\u0432": "b",  # в
    "\u0441": "c",  # с
    "\u0435": "e",  # е
    "\u0455": "s",  # ѕ
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u043a": "k",  # к
    "\u043c": "m",  # м
    "\u043d": "h",  # н
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0442": "t",  # т
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0501": "d",  # ԁ
    "\u0261": "g",  # ɡ
    # Cyrillic uppercase
    "\u0410": "a",
    "\u0412": "b",
    "\u0421": "c",
    "\u0415": "e",
    "\u041d": "h",
    "\u0406": "i",
    "\u041a": "k",
    "\u041c": "m",
    "\u041e": "o",
    "\u0420": "p",
    "\u0422": "t",
    "\u0425": "x",
    # Greek
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bd": "v",  # ν
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c4": "t",  # τ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
})

# Leet / visual confusable skeleton mapping (UTS #39 inspired)
_SKELETON_CHAR_MAP = str.maketrans({
    "0": "o",
    "1": "l",
    "i": "l",
    "|": "l",
    "3": "e",
    "4": "a",
    "@": "a",
    "5": "s",
    "$": "s",
    "7": "t",
    "8": "b",
})

_LEET_CHARS = frozenset("0134578@$|")

_PAYMENT_TITLE_KEYWORDS = (
    "결제", "pay", "payment", "order", "checkout", "billing",
    "login", "signin", "sign in", "verify", "verification", "security",
    "인증", "로그인", "본인확인", "비밀번호", "카드",
)

# Note: 'tel' intentionally excluded because legitimate e-commerce checkouts routinely ask for shipping phone numbers
_SENSITIVE_INPUT_MARKERS = (
    "password", "passwd", "pwd", "card", "cvc", "cvv", "pin", "ssn", "rrn", "account",
)

# Brand SLDs that are also common English dictionary words -> require phishing affix or content corroboration
_GENERIC_ENGLISH_BRAND_SLDS = frozenset({
    "apple", "chase", "stripe", "toss", "amazon", "ebay",
})

# Distinctive non-English brand tokens (>=5 chars) safe for high-confidence domain matching
_DISTINCTIVE_SHORT_BRANDS = frozenset({"naver", "kakao", "payco"})

_COMBO_SQUAT_AFFIXES_RAW = (
    "pay", "login", "signin", "auth", "verify", "verification", "secure", "security",
    "safe", "cert", "order", "billing", "account", "update", "confirm", "support",
    "help", "service", "official", "event", "gift", "check", "alert", "notice",
    "fake", "evil", "bank", "card", "wallet", "checkout", "shop", "mall", "store",
    "sale", "delivery", "notice", "protect", "locked",
)
_COMBO_SQUAT_AFFIXES = tuple(
    affix.translate(_SKELETON_CHAR_MAP) for affix in _COMBO_SQUAT_AFFIXES_RAW
)


def extract_hostname(raw_domain: str = "", raw_url: str = "") -> str:
    """Safely extract and normalize lowercase ASCII/Unicode hostname without port or path."""
    candidate = (raw_domain or "").strip()
    if not candidate and raw_url:
        candidate = raw_url.strip()

    if not candidate:
        return ""

    if "://" in candidate or "/" in candidate or "?" in candidate:
        to_parse = candidate if "://" in candidate else f"http://{candidate}"
        try:
            parsed = urlparse(to_parse)
            candidate = parsed.hostname or ""
        except ValueError:
            candidate = ""
    else:
        if "@" in candidate:
            candidate = candidate.rsplit("@", 1)[-1]
        if ":" in candidate and not candidate.startswith("["):
            candidate = candidate.split(":", 1)[0]
        candidate = candidate.strip("[]")

    return candidate.strip().rstrip(".").lower()


def decode_idna_hostname(hostname: str) -> Tuple[str, bool]:
    """Decode punycode labels (xn--) to Unicode and report whether hostname is an IDN."""
    if not hostname:
        return "", False

    is_idn = any(ord(ch) > 127 for ch in hostname) or "xn--" in hostname
    labels = hostname.split(".")
    decoded_labels: List[str] = []
    for label in labels:
        if label.startswith("xn--"):
            try:
                decoded_labels.append(label.encode("ascii").decode("idna"))
                is_idn = True
            except UnicodeError:
                decoded_labels.append(label)
        else:
            decoded_labels.append(label)

    return ".".join(decoded_labels).lower(), is_idn


def is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal."""
    if not hostname:
        return False
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def extract_domain_parts(hostname: str) -> Tuple[str, str, str, str]:
    """
    Split a hostname into (subdomain, sld, suffix, registrable_domain).
    Uses bundled offline tldextract when available, falling back to multi-part suffix matching.
    """
    if not hostname or is_ip_address(hostname) or "." not in hostname:
        return "", hostname, "", hostname

    if _TLD_EXTRACTOR is not None:
        ext = _TLD_EXTRACTOR(hostname)
        registrable = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else hostname
        return ext.subdomain, ext.domain, ext.suffix, registrable

    parts = hostname.split(".")
    if len(parts) >= 3:
        last_two = ".".join(parts[-2:])
        if last_two in _MULTI_PART_SUFFIXES:
            suffix = last_two
            sld = parts[-3]
            subdomain = ".".join(parts[:-3])
            return subdomain, sld, suffix, f"{sld}.{suffix}"

    suffix = parts[-1]
    sld = parts[-2]
    subdomain = ".".join(parts[:-2])
    return subdomain, sld, suffix, f"{sld}.{suffix}"


def normalize_homoglyphs(text: str) -> str:
    """Apply NFKC and map Cyrillic/Greek lookalikes to Latin lowercase."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", text).lower()
    return nfkc.translate(_HOMOGLYPH_MAP)


def to_confusable_skeleton(text: str) -> str:
    """
    Produce a visual confusable skeleton for comparing domains against brand names.
    Handles Cyrillic/Greek homoglyphs, leet digits (0->o, 1->l, 3->e, etc.),
    and multi-character visual spoofs (rn->m, vv->w).
    """
    norm = normalize_homoglyphs(text)
    norm = norm.replace("rn", "m").replace("vv", "w")
    return norm.translate(_SKELETON_CHAR_MAP)


def is_domain_match(hostname: str, target_domain: str) -> bool:
    """
    Strict domain boundary match: exact equality or proper subdomain only.
    Prevents suffix bypasses such as 'evilnaver.com' matching 'naver.com'.
    """
    if not hostname or not target_domain:
        return False
    h = hostname.strip().rstrip(".").lower()
    t = target_domain.strip().rstrip(".").lower()
    if not h or not t:
        return False
    return h == t or h.endswith("." + t)


def tokenize_domain(hostname: str) -> List[str]:
    """Split a hostname into label tokens across dots, hyphens, and underscores."""
    if not hostname:
        return []
    return [tok for tok in re.split(r"[.\-_]+", hostname.lower()) if tok]


class PhishingDetector:
    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        raw_whitelist = self._load_json("whitelist.json", "whitelist")
        raw_blacklist = self._load_json("blacklist.json", "blacklist")
        raw_brands = self._load_json("brands.json", "brands")

        self.whitelist = self._clean_domain_list(raw_whitelist)
        self.blacklist = self._clean_domain_list(raw_blacklist)
        self.brands = self._prepare_brands(raw_brands)

    def _load_json(self, filename: str, key: str) -> List[Any]:
        path = os.path.join(self.data_dir, filename)
        if not os.path.exists(path):
            return []
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data.get(key, [])
        except Exception as e:
            print(f"[Error] Failed to load {filename}: {e}")
            return []

    @staticmethod
    def _clean_domain_list(domains: List[Any]) -> List[str]:
        cleaned: List[str] = []
        seen = set()
        for item in domains:
            if not isinstance(item, str):
                continue
            host = extract_hostname(item)
            if host and host not in seen:
                seen.add(host)
                cleaned.append(host)
        return cleaned

    @staticmethod
    def _prepare_brands(raw_brands: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        prepared: List[Dict[str, Any]] = []
        for brand in raw_brands:
            official_domains: List[str] = []
            official_registrables: List[str] = []
            official_slds: List[str] = []

            for raw_dom in brand.get("official_domains", []):
                host = extract_hostname(raw_dom)
                if not host:
                    continue
                if host not in official_domains:
                    official_domains.append(host)
                _, sld, _, reg = extract_domain_parts(host)
                if reg and reg not in official_registrables:
                    official_registrables.append(reg)
                if sld and sld not in official_slds:
                    official_slds.append(sld)

            ascii_tokens: List[str] = []
            for kw in brand.get("keywords", []):
                kw_clean = kw.strip().lower()
                if kw_clean and all(ord(c) < 128 for c in kw_clean):
                    compact = re.sub(r"\s+", "", kw_clean)
                    if len(compact) >= 4 and compact not in ascii_tokens:
                        ascii_tokens.append(compact)
            for sld in official_slds:
                if len(sld) >= 4 and sld not in ascii_tokens:
                    ascii_tokens.append(sld)

            prepared.append({
                "id": brand.get("id", ""),
                "name": brand.get("name", ""),
                "official_domains": official_domains,
                "official_registrables": official_registrables,
                "official_slds": official_slds,
                "keywords": [k.strip().lower() for k in brand.get("keywords", []) if k and k.strip()],
                "ascii_tokens": ascii_tokens,
                "redirect_url": brand.get("redirect_url", "https://pay.naver.com"),
            })
        return prepared

    def is_whitelisted(self, hostname: str) -> bool:
        """Return True iff hostname strictly matches or is a subdomain of a whitelisted domain."""
        if not hostname:
            return False
        return any(is_domain_match(hostname, w) for w in self.whitelist)

    def is_blacklisted(self, hostname: str) -> bool:
        """Return True iff hostname strictly matches or is a subdomain of a blacklisted domain."""
        if not hostname:
            return False
        return any(is_domain_match(hostname, b) for b in self.blacklist)

    def _is_official_for_brand(self, hostname: str, brand: Dict[str, Any]) -> bool:
        return any(is_domain_match(hostname, od) for od in brand["official_domains"])

    def _analyze_domain_impersonation(
        self,
        ascii_host: str,
        decoded_host: str,
        is_idn: bool,
    ) -> Tuple[Optional[Dict[str, Any]], int, List[str], Optional[Dict[str, Any]]]:
        """
        Step 3: Analyze domain-level spoofing.
        Returns: (immediate_block_response, soft_score, soft_signals, matched_brand)
        - High-confidence spoofs (Homograph, Leet, Subdomain-official-domain embed, Combo-squatting, Transposition)
          return an immediate DANGER response.
        - Ambiguous signals (1-char substitution that could be a real English word, or generic English brand
          word without phishing affixes) return soft_score + soft_signals for Step 4 content corroboration.
        """
        if not decoded_host or is_ip_address(decoded_host):
            return None, 0, [], None

        safe_display = html.escape(ascii_host)
        subdomain, sld, suffix, registrable = extract_domain_parts(decoded_host)
        sld_homoglyph = normalize_homoglyphs(sld)
        sld_skeleton = to_confusable_skeleton(sld)
        reg_skeleton = to_confusable_skeleton(registrable)

        raw_tokens = tokenize_domain(decoded_host)
        homoglyph_tokens = [normalize_homoglyphs(t) for t in raw_tokens]
        skeleton_tokens = [to_confusable_skeleton(t) for t in raw_tokens]
        has_any_phishing_affix = any(
            any(affix == st or (len(st) > len(affix) and affix in st) for affix in _COMBO_SQUAT_AFFIXES)
            for st in skeleton_tokens
        )

        best_soft_score = 0
        best_soft_signals: List[str] = []
        best_soft_brand: Optional[Dict[str, Any]] = None

        for brand in self.brands:
            if self._is_official_for_brand(ascii_host, brand) or self._is_official_for_brand(decoded_host, brand):
                continue

            brand_name = brand["name"]
            redirect_url = brand["redirect_url"]

            # 3-A. Exact Homograph / Leet / Wrong-TLD Brand SLD Impersonation
            for official_reg, official_sld in zip(brand["official_registrables"], brand["official_slds"]):
                if len(official_sld) < 4:
                    continue
                official_sld_skel = to_confusable_skeleton(official_sld)
                if sld_skeleton == official_sld_skel and registrable != official_reg:
                    is_leet_or_homoglyph = (
                        is_idn
                        or sld_homoglyph != sld
                        or any(ch in _LEET_CHARS for ch in sld)
                        or "rn" in sld
                        or "vv" in sld
                    )
                    if is_leet_or_homoglyph:
                        return {
                            "is_phishing": True,
                            "risk_level": "DANGER",
                            "score": 95,
                            "reason": (
                                f"도메인(<strong>{safe_display}</strong>)이 시각적 유사 문자(Homograph/치환 문자)를 이용해 "
                                f"공식 도메인(<strong>{html.escape(official_reg)}</strong>)을 정교하게 위장하고 있습니다.<br/>"
                                f"<strong>{html.escape(brand_name)}</strong> 사칭 피싱 사이트로 판별되었습니다."
                            ),
                            "badge_text": "🚨 시각적 위장(Homograph) 도메인",
                            "redirect_url": redirect_url,
                        }, 0, [], brand

                    # Wrong-TLD check: distinctive brands (naver.xyz, coupang.top) block immediately;
                    # generic English words (apple.org, stripe.io) require corroboration unless on high-abuse TLD
                    if official_sld not in _GENERIC_ENGLISH_BRAND_SLDS or suffix in _HIGH_ABUSE_TLDS:
                        return {
                            "is_phishing": True,
                            "risk_level": "DANGER",
                            "score": 90,
                            "reason": (
                                f"공식 도메인(<strong>{html.escape(official_reg)}</strong>)과 동일한 브랜드명을 다른 최상위 도메인(.{html.escape(suffix)})에 "
                                f"등록한 사칭 도메인(<strong>{safe_display}</strong>)입니다.<br/>"
                                f"<strong>{html.escape(brand_name)}</strong> 공식 서비스가 아닙니다."
                            ),
                            "badge_text": "🚨 유사 TLD 사칭 도메인",
                            "redirect_url": redirect_url,
                        }, 0, [], brand

                    if 35 > best_soft_score:
                        best_soft_score = 35
                        best_soft_signals = [
                            f"도메인(<strong>{safe_display}</strong>)이 '{html.escape(brand_name)}' 공식 명칭과 동일하나 다른 TLD를 사용함"
                        ]
                        best_soft_brand = brand

            # 3-B. Brand Keyword Abuse & Subdomain Spoofing (e.g. naver.com.evil.xyz, toss-pay-auth.kr)
            # First check explicit official-domain embedding inside subdomain (e.g. naver.com.evil.xyz)
            if subdomain:
                for official_reg in brand["official_registrables"]:
                    if official_reg in subdomain or to_confusable_skeleton(official_reg) in to_confusable_skeleton(subdomain):
                        return {
                            "is_phishing": True,
                            "risk_level": "DANGER",
                            "score": 95,
                            "reason": (
                                f"서브도메인 영역에 공식 도메인(<strong>{html.escape(official_reg)}</strong>)을 삽입해 "
                                f"사용자를 속이는 위장 주소(<strong>{safe_display}</strong>)입니다."
                            ),
                            "badge_text": "🚨 서브도메인 사칭 피싱",
                            "redirect_url": redirect_url,
                        }, 0, [], brand

            for token_kw in brand["ascii_tokens"]:
                kw_skel = to_confusable_skeleton(token_kw)
                is_generic_word = token_kw in _GENERIC_ENGLISH_BRAND_SLDS

                # Case 1: Exact token match across hyphen/dot boundaries
                if token_kw in homoglyph_tokens or kw_skel in skeleton_tokens:
                    # Generic English words (e.g. 'green-apple.com', 'coin-toss.io') only immediate-block
                    # when combined with a phishing affix (e.g. 'apple-pay-update.com', 'toss-pay-auth.kr') or high-abuse TLD
                    if not is_generic_word or has_any_phishing_affix or suffix in _HIGH_ABUSE_TLDS:
                        return {
                            "is_phishing": True,
                            "risk_level": "DANGER",
                            "score": 90,
                            "reason": (
                                f"도메인 주소(<strong>{safe_display}</strong>)에 공식 브랜드명(<strong>{html.escape(token_kw)}</strong>)을 "
                                f"무단 포함하여 사칭하고 있습니다.<br/>"
                                f"<strong>{html.escape(brand_name)}</strong> 공식 서비스가 아닌 피싱/스미싱 사이트입니다."
                            ),
                            "badge_text": "🚨 브랜드 도메인 사칭",
                            "redirect_url": redirect_url,
                        }, 0, [], brand

                    # Generic word without phishing affix -> soft signal requiring content corroboration
                    if 30 > best_soft_score:
                        best_soft_score = 30
                        best_soft_signals = [
                            f"도메인에 '{html.escape(brand_name)}'와 관련된 일반 영단어({html.escape(token_kw)})가 포함됨"
                        ]
                        best_soft_brand = brand

                # Case 2: Concatenated brand name (distinctive brands >= 6 chars or unique non-English brands)
                elif len(token_kw) >= 6 or token_kw in _DISTINCTIVE_SHORT_BRANDS:
                    if any(token_kw in t or kw_skel in st for t, st in zip(homoglyph_tokens, skeleton_tokens)):
                        return {
                            "is_phishing": True,
                            "risk_level": "DANGER",
                            "score": 90,
                            "reason": (
                                f"도메인 주소(<strong>{safe_display}</strong>)에 공식 브랜드명(<strong>{html.escape(token_kw)}</strong>)을 "
                                f"무단 포함하여 사칭하고 있습니다.<br/>"
                                f"<strong>{html.escape(brand_name)}</strong> 공식 서비스가 아닌 피싱/스미싱 사이트입니다."
                            ),
                            "badge_text": "🚨 브랜드 도메인 사칭",
                            "redirect_url": redirect_url,
                        }, 0, [], brand

                # Case 3: Combo-squatting for shorter English brand words (e.g. chaselogin, appleverify, tosscert)
                else:
                    for t, st in zip(homoglyph_tokens, skeleton_tokens):
                        if token_kw in t or kw_skel in st:
                            remainder = st.replace(kw_skel, "", 1)
                            if any(affix in remainder for affix in _COMBO_SQUAT_AFFIXES):
                                return {
                                    "is_phishing": True,
                                    "risk_level": "DANGER",
                                    "score": 90,
                                    "reason": (
                                        f"도메인 주소(<strong>{safe_display}</strong>)가 공식 브랜드명(<strong>{html.escape(token_kw)}</strong>)과 "
                                        f"인증/결제 키워드를 결합해 사칭하고 있습니다.<br/>"
                                        f"<strong>{html.escape(brand_name)}</strong> 공식 서비스가 아닙니다."
                                    ),
                                    "badge_text": "🚨 브랜드 도메인 사칭",
                                    "redirect_url": redirect_url,
                                }, 0, [], brand

            # 3-C. Damerau-Levenshtein Typosquatting Analysis on SLD
            for official_reg, official_sld in zip(brand["official_registrables"], brand["official_slds"]):
                if len(official_sld) < 4:
                    continue

                official_sld_skel = to_confusable_skeleton(official_sld)
                dl_dist = min(
                    DamerauLevenshtein.distance(sld_homoglyph, official_sld),
                    DamerauLevenshtein.distance(sld_skeleton, official_sld_skel),
                )
                lev_dist = min(
                    Levenshtein.distance(sld_homoglyph, official_sld),
                    Levenshtein.distance(sld_skeleton, official_sld_skel),
                )
                sld_sim = max(
                    fuzz.ratio(sld_homoglyph, official_sld),
                    fuzz.ratio(sld_skeleton, official_sld_skel),
                )

                # Adjacent transposition (e.g. naevr vs naver, amzaon vs amazon): Damerau=1, Levenshtein=2
                # Virtually never happens by coincidence on >=5-char brand names -> high confidence block
                is_transposition = len(official_sld) >= 5 and dl_dist == 1 and lev_dist == 2 and sld_sim >= 78
                if is_transposition:
                    return {
                        "is_phishing": True,
                        "risk_level": "DANGER",
                        "score": 88,
                        "reason": (
                            f"공식 도메인(<strong>{html.escape(official_reg)}</strong>)의 철자 순서를 바꾼 "
                            f"오타 사칭 도메인(Typosquatting: <strong>{safe_display}</strong>)입니다.<br/>"
                            f"<strong>{html.escape(brand_name)}</strong>을(를) 사칭하는 피싱 사이트로 판단됩니다."
                        ),
                        "badge_text": "🚨 유사 도메인 사칭",
                        "redirect_url": redirect_url,
                    }, 0, [], brand

                # Single-character edit/substitution (e.g. apply.com vs apple.com, never.com vs naver.com,
                # stride.com vs stripe.com): could be a legitimate English word!
                # -> Do NOT immediate-block on normal TLDs; pass +40 soft signal to Step 4 for content corroboration.
                is_single_edit = (
                    (len(official_sld) >= 5 and dl_dist == 1 and sld_sim >= 78)
                    or (len(official_sld) >= 7 and dl_dist == 2 and sld_sim >= 82)
                )
                if is_single_edit:
                    # If combined with high-abuse TLD or phishing subdomain affix (e.g. pay.never.xyz), escalate faster
                    soft_pts = 40
                    if suffix in _HIGH_ABUSE_TLDS or has_any_phishing_affix:
                        soft_pts = 55
                    if soft_pts > best_soft_score:
                        best_soft_score = soft_pts
                        best_soft_signals = [
                            f"도메인(<strong>{safe_display}</strong>)이 공식 도메인(<strong>{html.escape(official_reg)}</strong>)과 1~2글자 차이로 유사함"
                        ]
                        best_soft_brand = brand

        return None, best_soft_score, best_soft_signals, best_soft_brand

    def _inspect_form_actions(
        self,
        form_actions: List[str],
        current_registrable: str,
    ) -> Tuple[int, List[str]]:
        """Analyze <form action> endpoints with strict URL host parsing (prevents query-string whitelist bypass)."""
        score = 0
        signals: List[str] = []
        flagged_exfil = False
        flagged_ip = False
        flagged_external = False

        for action in form_actions:
            if not isinstance(action, str):
                continue
            raw_action = action.strip()
            if not raw_action or raw_action.startswith(("#", "javascript:", "/")):
                continue

            if "://" not in raw_action and not raw_action.startswith("//"):
                continue

            parse_target = f"https:{raw_action}" if raw_action.startswith("//") else raw_action
            try:
                parsed = urlparse(parse_target)
            except ValueError:
                continue

            action_host = (parsed.hostname or "").strip().rstrip(".").lower()
            if not action_host:
                continue

            if self.is_whitelisted(action_host):
                continue

            if not flagged_exfil and any(is_domain_match(action_host, ex) for ex in _EXFILTRATION_HOSTS):
                score += 65
                signals.append(f"입력 정보가 외부 메신저/웹훅({html.escape(action_host)})으로 전송되도록 설정됨")
                flagged_exfil = True
                continue

            if not flagged_ip and is_ip_address(action_host):
                score += 50
                signals.append(f"결제/입력 폼이 외부 IP 주소({html.escape(action_host)})로 직접 전송됨")
                flagged_ip = True
                continue

            _, _, _, action_reg = extract_domain_parts(action_host)
            if not flagged_external and action_reg and action_reg != current_registrable:
                score += 35
                signals.append(f"폼 데이터가 제3자 미검증 외부 도메인({html.escape(action_host)})으로 전송됨")
                flagged_external = True

        return score, signals

    def _weighted_risk_analysis(
        self,
        url: str,
        ascii_host: str,
        decoded_host: str,
        is_idn: bool,
        title: str,
        content: str,
        form_actions: List[str],
        input_types: List[str],
        domain_soft_score: int = 0,
        domain_soft_signals: Optional[List[str]] = None,
        domain_soft_brand: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Step 4: Combine domain, content, form exfiltration, and structural signals into a 0-100 3-tier risk score."""
        score = domain_soft_score
        signals: List[str] = list(domain_soft_signals or [])
        matched_brand: Optional[Dict[str, Any]] = domain_soft_brand

        subdomain, _, suffix, registrable = extract_domain_parts(decoded_host)

        # 4-A. Brand Impersonation in Title (Site Identity) vs Body (often legitimate payment option)
        brand_in_title = False
        brand_in_content = False
        for brand in self.brands:
            in_title = any(kw in title for kw in brand["keywords"])
            in_content = any(kw in content for kw in brand["keywords"])
            if in_title:
                matched_brand = brand
                brand_in_title = True
                score += 35
                signals.append(f"비공식 도메인 페이지 제목에서 '{html.escape(brand['name'])}' 사칭 키워드 감지")
                break
            elif in_content and not brand_in_content:
                if matched_brand is None:
                    matched_brand = brand
                brand_in_content = True
                # Low weight (+10): legitimate Korean/global shops routinely list NaverPay/KakaoPay/PayPal as checkout options
                score += 10
                signals.append(f"페이지 본문에 '{html.escape(brand['name'])}' 관련 키워드 존재")

        # 4-B. Form Action Exfiltration / External Submission Analysis
        form_score, form_signals = self._inspect_form_actions(form_actions, registrable)
        score += form_score
        signals.extend(form_signals)

        # 4-C. Structural Domain & Transport Heuristics
        is_raw_ip = bool(ascii_host and is_ip_address(ascii_host))
        is_high_abuse_tld = suffix in _HIGH_ABUSE_TLDS

        if is_raw_ip:
            score += 35
            signals.append("도메인 대신 IP 주소 직접 접속")

        if is_high_abuse_tld:
            score += 20
            signals.append(f"피싱 악용 빈도가 높은 TLD(.{html.escape(suffix)}) 사용")

        if is_idn:
            score += 30
            signals.append("국제화 도메인(Punycode/IDN) 사용")

        if subdomain and (subdomain.count(".") >= 2 or ascii_host.count("-") >= 3):
            score += 15
            signals.append("비정상적으로 복잡한 서브도메인/하이픈 구조")

        # 4-D. Payment / Credential Harvesting Context
        # Only add weight when backed by a strong anomaly anchor (NOT mere payment-option text on a normal shop!)
        has_strong_anchor = (
            brand_in_title
            or domain_soft_score > 0
            or form_score > 0
            or is_raw_ip
            or is_idn
            or is_high_abuse_tld
        )

        has_payment_title = any(k in title for k in _PAYMENT_TITLE_KEYWORDS)
        if has_payment_title and has_strong_anchor:
            score += 20
            signals.append("결제·로그인·인증 유도 페이지 패턴 감지")

        normalized_inputs = [str(i).lower() for i in input_types]
        has_sensitive_input = any(
            any(marker in inp for marker in _SENSITIVE_INPUT_MARKERS)
            for inp in normalized_inputs
        )
        if has_sensitive_input and has_strong_anchor:
            score += 15
            signals.append("비밀번호/카드/계좌 등 민감 입력 필드 존재")

        if url.lower().startswith("http://") and (has_sensitive_input or (has_payment_title and has_strong_anchor)):
            score += 25
            signals.append("암호화되지 않은 HTTP 평문 연결에서 결제/인증 요청")

        clamped_score = min(score, 100)
        brand_name = matched_brand["name"] if matched_brand else "공식 결제/금융 서비스"
        redirect_url = matched_brand["redirect_url"] if matched_brand else "https://pay.naver.com"
        detail_html = "<br/>• ".join(signals[:3])

        # Tier 1: High-Confidence Phishing (DANGER >= 75) -> Full-screen block modal
        if clamped_score >= 75:
            return {
                "is_phishing": True,
                "risk_level": "DANGER",
                "score": clamped_score,
                "reason": (
                    f"공식 주소가 아님에도 <strong>{html.escape(brand_name)}</strong> 사칭 또는 비정상 정보 유출 위험 지표가 "
                    f"복합적으로 감지되었습니다.<br/>• {detail_html}"
                ),
                "badge_text": "🚨 복합 위험 피싱 감지" if not matched_brand else "🚨 브랜드 사칭 피싱",
                "redirect_url": redirect_url,
            }

        # Tier 2: Moderate Suspicion (WARNING 50-74) -> Non-blocking top warning banner
        if clamped_score >= 50:
            return {
                "is_phishing": False,
                "risk_level": "WARNING",
                "score": clamped_score,
                "reason": (
                    f"의심스러운 신호가 일부 감지되었습니다. 결제나 로그인 전 주소를 다시 확인하세요.<br/>• {detail_html}"
                ),
                "badge_text": "🟡 피싱 주의 필요",
                "redirect_url": redirect_url,
            }

        # Tier 3: Safe (< 50)
        return {
            "is_phishing": False,
            "risk_level": "SAFE",
            "score": clamped_score,
            "reason": "특별한 사칭 의심 지표나 피싱 패턴이 감지되지 않았습니다.",
            "badge_text": "🟢 안전",
            "redirect_url": "",
        }

    def analyze(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        url = str(payload.get("url", "") or "")
        raw_domain = str(payload.get("domain", "") or "")
        title = str(payload.get("title", "") or "").lower()
        content = str(payload.get("contentSnippet", "") or "").lower()
        form_actions = payload.get("formActions") or []
        input_types = payload.get("inputTypes") or []

        ascii_host = extract_hostname(raw_domain, url)
        decoded_host, is_idn = decode_idna_hostname(ascii_host)

        # --- Step 1: Strict Whitelist Check ---
        if ascii_host and self.is_whitelisted(ascii_host):
            return {
                "is_phishing": False,
                "risk_level": "SAFE",
                "score": 0,
                "reason": "검증된 공식 안전 도메인입니다.",
                "badge_text": "🟢 안전",
                "redirect_url": "",
            }

        # --- Step 2: Strict Blacklist Check ---
        if ascii_host and (self.is_blacklisted(ascii_host) or self.is_blacklisted(decoded_host)):
            return {
                "is_phishing": True,
                "risk_level": "DANGER",
                "score": 100,
                "reason": f"접속하신 도메인(<strong>{html.escape(ascii_host)}</strong>)은 실시간 블랙리스트 DB에 등록된 악성 피싱 사이트입니다.",
                "badge_text": "🔴 블랙리스트 차단",
                "redirect_url": self._guess_redirect_url(decoded_host, title, content),
            }

        # --- Step 3: Normalized Domain, Homograph & Typosquatting Analysis ---
        immediate_block, soft_score, soft_signals, soft_brand = self._analyze_domain_impersonation(
            ascii_host, decoded_host, is_idn
        )
        if immediate_block is not None:
            return immediate_block

        # --- Step 4: Weighted Multi-Signal Corroboration & Anomaly Analysis ---
        return self._weighted_risk_analysis(
            url=url,
            ascii_host=ascii_host,
            decoded_host=decoded_host,
            is_idn=is_idn,
            title=title,
            content=content,
            form_actions=form_actions,
            input_types=input_types,
            domain_soft_score=soft_score,
            domain_soft_signals=soft_signals,
            domain_soft_brand=soft_brand,
        )

    def _guess_redirect_url(self, hostname: str, title: str, content: str) -> str:
        haystack = f"{hostname} {title} {content}".lower()
        for brand in self.brands:
            if any(kw in haystack for kw in brand["keywords"]) or any(t in haystack for t in brand["ascii_tokens"]):
                return brand["redirect_url"]
        return "https://pay.naver.com"
