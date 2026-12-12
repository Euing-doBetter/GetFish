"""
Automated security & regression tests for GetFish PhishingDetector (Hardened v2).
Run with: backend/venv/bin/python -m unittest backend/tests/test_detector.py -v
"""

import os
import sys
import unittest

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from engine.detector import (  # noqa: E402
    PhishingDetector,
    decode_idna_hostname,
    extract_domain_parts,
    extract_hostname,
    is_domain_match,
    to_confusable_skeleton,
)


class TestGetFishSecurityEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = PhishingDetector(data_dir=os.path.join(BACKEND_DIR, "data"))

    # ------------------------------------------------------------------
    # 1. Whitelist Bypass Fixes
    # ------------------------------------------------------------------
    def test_whitelist_boundary_blocks_suffix_spoofing(self):
        self.assertFalse(is_domain_match("evilnaver.com", "naver.com"))
        self.assertFalse(self.detector.is_whitelisted("evilnaver.com"))
        self.assertFalse(self.detector.is_whitelisted("fakenaver.com"))
        self.assertFalse(self.detector.is_whitelisted("naver.com.evil.xyz"))
        self.assertFalse(self.detector.is_whitelisted("inicis-phishing.xyz"))
        self.assertFalse(self.detector.is_whitelisted("korail-scam.top"))

    def test_shared_hosting_cannot_bypass_whitelist(self):
        self.assertTrue(self.detector.is_whitelisted("getfish.onrender.com"))
        self.assertFalse(self.detector.is_whitelisted("naver-pay-fake.onrender.com"))
        self.assertFalse(self.detector.is_whitelisted("toss-scam.vercel.app"))
        self.assertFalse(self.detector.is_whitelisted("paypal-verify.github.io"))

        res = self.detector.analyze({
            "url": "https://naver-pay-fake.vercel.app/pay",
            "domain": "naver-pay-fake.vercel.app",
            "title": "네이버페이 결제",
        })
        self.assertTrue(res["is_phishing"])

    def test_subdomain_spoofing_blocked(self):
        res = self.detector.analyze({
            "url": "https://naver.com.evil.xyz/login",
            "domain": "naver.com.evil.xyz",
            "title": "로그인",
        })
        self.assertTrue(res["is_phishing"])
        self.assertGreaterEqual(res["score"], 85)

    def test_form_action_query_string_whitelist_bypass_fixed(self):
        res = self.detector.analyze({
            "url": "https://promo-checkout-99.com/order",
            "domain": "promo-checkout-99.com",
            "title": "네이버페이 안전결제",
            "formActions": ["https://evil-stealer.net/collect?ref=pay.naver.com"],
            "inputTypes": ["password", "tel"],
            "contentSnippet": "네이버페이 주문 결제 확인",
        })
        self.assertTrue(res["is_phishing"])
        self.assertIn("evil-stealer.net", res["reason"])

    # ------------------------------------------------------------------
    # 2. Homograph / Punycode / Leet / Subdomain Typosquatting
    # ------------------------------------------------------------------
    def test_punycode_cyrillic_homograph_blocked(self):
        # Cyrillic small letter 'а' (\u0430) inside "nаver.com"
        cyrillic_punycode = "n\u0430ver.com".encode("idna").decode("ascii")
        decoded, is_idn = decode_idna_hostname(cyrillic_punycode)
        self.assertTrue(is_idn)
        self.assertEqual(to_confusable_skeleton(decoded), "naver.com")

        res = self.detector.analyze({
            "url": f"https://{cyrillic_punycode}/pay",
            "domain": cyrillic_punycode,
            "title": "결제",
        })
        self.assertTrue(res["is_phishing"])
        self.assertGreaterEqual(res["score"], 90)

    def test_leet_and_wrong_tld_impersonation_blocked(self):
        for fake_domain in [
            "paypa1.com",
            "c0upang.com",
            "str1pe.com",
            "naver.xyz",
            "pay.secure.naevr.com",
            "amzaon.com",
            "evilnaver.com",
            "chaselogin.com",
            "appleverify.com",
            "tosscert.com",
        ]:
            with self.subTest(domain=fake_domain):
                res = self.detector.analyze({
                    "url": f"https://{fake_domain}/",
                    "domain": fake_domain,
                    "title": "Checkout",
                })
                self.assertTrue(res["is_phishing"], f"Expected phishing for {fake_domain}, got {res}")

    # ------------------------------------------------------------------
    # 3. Weighted Multi-Signal Risk Scoring (Arbitrary Domains & Exfiltration)
    # ------------------------------------------------------------------
    def test_telegram_webhook_exfiltration_blocked(self):
        res = self.detector.analyze({
            "url": "https://event-gift-2026.xyz/claim",
            "domain": "event-gift-2026.xyz",
            "title": "경품 본인 인증",
            "formActions": ["https://api.telegram.org/bot123456:ABC/sendMessage"],
            "inputTypes": ["text", "password"],
            "contentSnippet": "인증번호를 입력하세요",
        })
        self.assertTrue(res["is_phishing"])
        self.assertIn("api.telegram.org", res["reason"])

    def test_raw_ip_http_payment_page_blocked(self):
        res = self.detector.analyze({
            "url": "http://198.51.100.42/pay",
            "domain": "198.51.100.42",
            "title": "안전 결제 확인",
            "formActions": ["http://198.51.100.42/submit"],
            "inputTypes": ["password", "card"],
            "contentSnippet": "토스페이먼츠 카드 결제",
        })
        self.assertTrue(res["is_phishing"])

    # ------------------------------------------------------------------
    # 4. Legitimate Sites & False-Positive Prevention
    # ------------------------------------------------------------------
    def test_official_whitelisted_domains_pass(self):
        for safe_domain in [
            "pay.naver.com",
            "orders.pay.naver.com",
            "letskorail.com",
            "etk.srail.kr",
            "srail.or.kr",
            "kspay.ksnet.to",
            "inicis.co.kr",
            "getfish.onrender.com",
        ]:
            with self.subTest(domain=safe_domain):
                res = self.detector.analyze({"url": f"https://{safe_domain}", "domain": safe_domain})
                self.assertFalse(res["is_phishing"], f"False positive on official domain {safe_domain}")
                self.assertEqual(res["score"], 0)

    def test_unrelated_legitimate_domains_no_false_positives(self):
        cases = [
            {"domain": "purchase.com", "title": "Online Store", "contentSnippet": "Buy books online"},
            {"domain": "pineapple.com", "title": "Tropical Fruits", "contentSnippet": "Fresh fruit guide"},
            {"domain": "boss.com", "title": "Audio Equipment", "contentSnippet": "Guitar pedals"},
            {"domain": "apply.com", "title": "Job Application Portal", "contentSnippet": "Apply for open positions"},
            {"domain": "never.com", "title": "Never Give Up Blog", "contentSnippet": "Daily essays and thoughts"},
            {"domain": "saver.com", "title": "Budgeting Tips", "contentSnippet": "Personal finance articles"},
            {"domain": "phase.com", "title": "Phase Design Studio", "contentSnippet": "UI motion design tool"},
            {"domain": "stride.com", "title": "Stride Running Club", "contentSnippet": "Marathon training plans"},
            {"domain": "green-apple.com", "title": "Organic Orchard", "contentSnippet": "Fresh farm apples"},
            {"domain": "coin-toss.io", "title": "Random Coin Flip", "contentSnippet": "Heads or tails simulator"},
            {"domain": "amazon-rainforest.org", "title": "Rainforest Conservation", "contentSnippet": "Wildlife protection"},
            {
                "domain": "my-cooking-blog.com",
                "title": "오늘의 요리 일기",
                "contentSnippet": "쿠팡에서 산 프라이팬으로 김치볶음밥을 만들었습니다.",
            },
        ]
        for case in cases:
            with self.subTest(domain=case["domain"]):
                res = self.detector.analyze({
                    "url": f"https://{case['domain']}/",
                    "domain": case["domain"],
                    "title": case["title"],
                    "contentSnippet": case["contentSnippet"],
                    "formActions": [],
                    "inputTypes": [],
                })
                self.assertFalse(res["is_phishing"], f"False positive on {case['domain']}: {res}")
                self.assertEqual(res["risk_level"], "SAFE", f"Unexpected warning on {case['domain']}: {res}")

    def test_legitimate_korean_and_global_malls_with_payment_options_pass(self):
        kr_mall = self.detector.analyze({
            "url": "https://mybrand-shop.co.kr/order/checkout",
            "domain": "mybrand-shop.co.kr",
            "title": "주문/결제 - 마이브랜드샵",
            "contentSnippet": "네이버페이 구매, 카카오페이, 토스페이먼츠 안전결제 지원. 배송지 연락처를 입력하세요.",
            "formActions": ["/order/submit"],
            "inputTypes": ["text", "tel", "email"],
        })
        self.assertFalse(kr_mall["is_phishing"])
        self.assertEqual(kr_mall["risk_level"], "SAFE")

        global_mall = self.detector.analyze({
            "url": "https://my-boutique-store.com/checkout",
            "domain": "my-boutique-store.com",
            "title": "Checkout - My Boutique",
            "contentSnippet": "Express checkout with PayPal, Apple Pay, or Stripe.",
            "formActions": ["https://my-boutique-store.com/api/checkout"],
            "inputTypes": ["text", "email", "tel"],
        })
        self.assertFalse(global_mall["is_phishing"])
        self.assertEqual(global_mall["risk_level"], "SAFE")

    def test_corroborated_typo_escalates_to_warning_or_danger(self):
        # Moderate suspicion: 1-char typo + generic login title (no brand claim) -> WARNING (non-blocking banner)
        warn_res = self.detector.analyze({
            "url": "https://apply.com/login",
            "domain": "apply.com",
            "title": "Account Login",
            "contentSnippet": "Sign in to your account",
            "formActions": [],
            "inputTypes": ["text"],
        })
        self.assertFalse(warn_res["is_phishing"])
        self.assertEqual(warn_res["risk_level"], "WARNING")

        # Corroborated phishing: 1-char typo + explicit Apple Pay impersonation title + sensitive inputs -> DANGER
        danger_res = self.detector.analyze({
            "url": "https://apply.com/verify",
            "domain": "apply.com",
            "title": "Apple Pay Security Verification",
            "contentSnippet": "Verify your Apple Pay card billing",
            "formActions": [],
            "inputTypes": ["password", "card"],
        })
        self.assertTrue(danger_res["is_phishing"])
        self.assertEqual(danger_res["risk_level"], "DANGER")

    def test_domain_part_extraction_multipart_suffix(self):
        sub, sld, suffix, reg = extract_domain_parts("pay.secure.example.co.kr")
        self.assertEqual(sub, "pay.secure")
        self.assertEqual(sld, "example")
        self.assertEqual(suffix, "co.kr")
        self.assertEqual(reg, "example.co.kr")

        self.assertEqual(extract_hostname("https://Pay.Naver.Com:443/order?a=1"), "pay.naver.com")


if __name__ == "__main__":
    unittest.main()
