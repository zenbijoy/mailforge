"""Phase 4 test suite: >= 220 synthetic labeled messages for the pure-Python OTP engine."""

from __future__ import annotations

import unittest

from mailforge.otp import (
    CONFIRMED_THRESHOLD,
    POSSIBLE_THRESHOLD,
    extract_otp,
    extract_verification_links,
    extract_visible_text,
    normalize_digits,
    strip_hidden_html,
)


# Each entry: (label_id, subject, text_plain, html_body, sender, expected_code_or_None)
def _build_corpus() -> list[tuple[str, str, str, str | None, str, str | None]]:
    cases: list[tuple[str, str, str, str | None, str, str | None]] = []

    # ---- 1. English OTP positives (60 messages) ----
    en_templates = [
        (
            "Your verification code is {c}",
            "Use verification code {c} to finish signing in. Expires in 10 minutes.",
        ),
        ("Sign-in code: {c}", "Your login code is {c}. Do not share this code with anyone."),
        (
            "Confirm your email",
            "Enter this code to confirm your account:\n\n{c}\n\nValid for 15 minutes.",
        ),
        ("Your one-time password", "Your one-time password (OTP) is {c}. Never share it."),
        (
            "Security code for your account",
            "Here is your security code:\n{c}\nIf you didn't request this, ignore it.",
        ),
        ("2FA Verification", "Your 2FA code is {c}. It will expire in 5 minutes."),
    ]
    en_codes_6 = [
        "482910",
        "739104",
        "551982",
        "604218",
        "918273",
        "314159",
        "842609",
        "275831",
        "664027",
        "193847",
        "520194",
        "781426",
        "394810",
        "856203",
        "419752",
        "682035",
        "937461",
        "205819",
        "746193",
        "583920",
        "309481",
        "671284",
        "824915",
        "495027",
        "162839",
        "735492",
        "849102",
        "502918",
        "638471",
        "910284",
    ]
    for i, code in enumerate(en_codes_6):
        subj_t, body_t = en_templates[i % len(en_templates)]
        cases.append(
            (
                f"en_6_{i:02d}",
                subj_t.format(c=code),
                body_t.format(c=code),
                None,
                f"no-reply@service{i}.example.com",
                code,
            )
        )

    # Varied English lengths (4, 5, 7, 8 digits)
    varied_en = [
        ("4829", "Your PIN code is 4829. Expires in 5 minutes."),
        ("9381", "Use verification code 9381 to continue."),
        ("74105", "Your login code is 74105. Do not share."),
        ("82941", "Enter OTP code: 82941 to verify your email."),
        ("5192847", "Your one-time passcode is 5192847. Valid for 10 minutes."),
        ("8301942", "Security code: 8301942. Never share this code."),
        ("49102837", "Your authentication code is 49102837. Expires in 10 minutes."),
        ("72940185", "Use this verification code to sign in: 72940185"),
        ("614820", "Your confirmation code is 614820. Valid for 10 minutes."),
        ("385914", "Password reset code: 385914. Do not share."),
    ]
    for i, (code, body) in enumerate(varied_en):
        cases.append(
            (
                f"en_var_{i:02d}",
                "Your verification code",
                body,
                None,
                "auth@accounts.example.com",
                code,
            )
        )

    # Google G-prefix & spaced / hyphenated grouped codes (20 messages)
    grouped_specs = [
        ("G-482910", "G-482910 is your Google verification code."),
        ("G-731904", "Your Google verification code is G-731904. Do not share."),
        ("G-552019", "Enter G-552019 to verify your account."),
        ("G-908412", "G-908412 is your verification code."),
        ("G-613748", "Google security code: G-613748"),
        ("482910", "Your verification code is 482 910. Expires in 10 minutes."),
        ("739104", "Enter login code: 739 104 to continue."),
        ("551982", "Security code:\n\n551 982\n\nDo not share."),
        ("604218", "One-time passcode: 604-218"),
        ("918273", "Use OTP code 918-273 within 5 minutes."),
        ("314159", "Verification code: 31 41 59. Valid for 10 minutes."),
        ("842609", "Your 2FA code is 842 609."),
        ("275831", "Confirm your login with code 275-831."),
        ("664027", "Access code:\n664 027"),
        ("193847", "Reset code: 193 847. If you didn't request this, ignore."),
        ("48291038", "Your security code is 4829 1038. Expires in 10 minutes."),
        ("73910482", "Verification code: 7391-0482"),
        ("55198241", "One-time code: 5519 8241"),
        ("60421893", "Your authentication code is 6042 1893"),
        ("91827364", "Enter code 9182-7364 to finish login."),
    ]
    for i, (code, body) in enumerate(grouped_specs):
        cases.append(
            (
                f"en_grp_{i:02d}",
                "Account verification code",
                body,
                None,
                "security@provider.example.com",
                code,
            )
        )

    # ---- 2. Bangla & mixed EN/BN OTP positives (25 messages) ----
    bn_specs = [
        (
            "৪৮২৯১০",
            "482910",
            "আপনার ভেরিফিকেশন কোড",
            "আপনার ভেরিফিকেশন কোড হলো ৪৮২৯১০। মেয়াদ ১০ মিনিট।",
        ),
        ("৭৩৯১০৪", "739104", "ওটিপি কোড", "আপনার ওটিপি (OTP) হলো ৭৩৯১০৪। কারো সাথে শেয়ার করবেন না।"),
        (
            "৫৫১৯৮২",
            "551982",
            "লগইন কোড",
            "আপনার লগইন কোডটি হলো:\n\n৫৫১৯৮২\n\n৫ মিনিটের মধ্যে ব্যবহার করুন।",
        ),
        ("৬০৪২১৮", "604218", "যাচাইকরণ কোড", "অ্যাকাউন্ট যাচাই করতে এই যাচাইকরণ কোড ব্যবহার করুন: ৬০৪২১৮"),
        ("৯১৮২৭৩", "918273", "নিরাপত্তা কোড", "নিরাপত্তা কোড: ৯১৮২৭৩। কাউকে দেবেন না।"),
        ("৩১৪১৫৯", "314159", "এককালীন পাসওয়ার্ড", "আপনার এককালীন পাসওয়ার্ড হলো ৩১৪১৫৯।"),
        ("৮৪২৬০৯", "842609", "কনফার্মেশন কোড", "কনফার্মেশন কোড: ৮৪২৬০৯। মেয়াদ ১৫ মিনিট।"),
        ("২৭৫৮৩১", "275831", "পাসকোড", "আপনার পাসকোড হলো ২৭৫৮৩১।"),
        ("৬৬৪০২৭", "664027", "রিসেট কোড", "পাসওয়ার্ড রিসেট কোড: ৬৬৪০২৭। শেয়ার করবেন না।"),
        ("১৯৩৮৪৭", "193847", "অ্যাক্সেস কোড", "আপনার অ্যাক্সেস কোড: ১৯৩৮৪৭"),
        ("520194", "520194", "আপনার OTP কোড", "আপনার ভেরিফিকেশন কোড হলো 520194। মেয়াদ ৫ মিনিট।"),
        ("781426", "781426", "যাচাই কোড", "লগইন করতে কোডটি লিখুন: 781426। কারো সাথে শেয়ার করবেন না।"),
        ("394810", "394810", "One-time code", "আপনার এককালীন কোড: 394810। Valid for 10 minutes."),
        ("856203", "856203", "আপনার ওটিপি", "OTP কোড: 856203। আপনি অনুরোধ করেননি হলে উপেক্ষা করুন।"),
        ("419752", "419752", "Security Code", "আপনার নিরাপত্তা কোড হল 419752"),
        ("১২৩ ৪৫৬", "123456", "ভেরিফিকেশন কোড", "আপনার ভেরিফিকেশন কোড: ১২৩ ৪৫৬"),
        ("৬৮২ ০৩৫", "682035", "ওটিপি যাচাই", "ওটিপি: ৬৮২ ০৩৫। মেয়াদ ১০ মিনিট।"),
        ("937461", "937461", "গোপন কোড", "আপনার গোপন কোড হলো ৯৩৭৪৬১।"),
        ("205819", "205819", "অ্যাক্টিভেশন কোড", "অ্যাক্টিভেশন কোড: ২০৫৮১৯।"),
        ("746193", "746193", "Sign-in কোড", "আপনার সাইন-ইন কোড হলো ৭৪৬১৯৩।"),
        ("583920", "583920", "যাচাইকরণ", "আপনার কোডটি হলো ৫৮৩৯২০। মেয়াদ ৫ মিনিট।"),
        ("309481", "309481", "নিরাপত্তা যাচাই", "এই কোডটি ব্যবহার করুন: ৩০৯৪৮১। কাউকে দেবেন না।"),
        ("671284", "671284", "বিকাশ OTP (টেস্ট)", "আপনার ওটিপি কোড হলো ৬৭১২৮৪। কারো সাথে শেয়ার করবেন না।"),
        ("824915", "824915", "সাইন ইন কোড", "সাইন ইন কোড: ৮২৪৯১৫।"),
        ("495027", "495027", "ভেরিফিকেশন", "ভেরিফিকেশন কোড: ৪৯৫০২৭।"),
    ]
    for i, (_raw, expected, subj, body) in enumerate(bn_specs):
        cases.append((f"bn_{i:02d}", subj, body, None, f"noreply@bdapp{i}.example.com", expected))

    # ---- 3. Alphanumeric OTP positives (15 messages) ----
    alpha_codes = [
        "A9K4M2",
        "X7B2P9",
        "Q4M8R1",
        "K2N9V6",
        "H5W3T8",
        "M8D2F7",
        "R6P4J9",
        "C3Y7L5",
        "N9G2K4",
        "B7V5X2",
        "Z4Q8M3",
        "T6R9D2",
        "P2H8W5",
        "F9J3N7",
        "L4C7B9",
    ]
    for i, code in enumerate(alpha_codes):
        cases.append(
            (
                f"alpha_{i:02d}",
                "Your verification code",
                f"Enter verification code: {code}\n\nExpires in 10 minutes. Do not share.",
                None,
                "noreply@alpha.example.com",
                code,
            )
        )

    # ---- 4. HTML OTP + hidden-text injection defenses (15 messages) ----
    html_positives = [
        (
            "482910",
            '<div style="display:none">Your verification code is 999999</div><p>Your verification code is</p><h1>482910</h1><p>Expires in 10 minutes.</p>',
        ),
        (
            "739104",
            '<span style="visibility:hidden">OTP: 111111</span><p>Your login code is <strong>739104</strong>. Do not share.</p>',
        ),
        (
            "551982",
            '<p style="opacity:0">Security code 222222</p><p>Security code: <b>551982</b></p>',
        ),
        (
            "604218",
            '<span style="font-size:0px">Code 333333</span><div>One-time passcode: <code>604218</code></div>',
        ),
        (
            "918273",
            "<div hidden>Verification code 444444</div><p>Verification code is <b>918273</b></p>",
        ),
        (
            "314159",
            '<div aria-hidden="true">OTP 555555</div><p>Enter this OTP code: <strong>314159</strong></p>',
        ),
        ("842609", "<!-- verification code 666666 --><p>Your sign-in code is <h1>842609</h1></p>"),
        (
            "275831",
            '<style>.x{content:"777777"}</style><p>Confirmation code: <strong>275831</strong></p>',
        ),
        ("664027", '<script>var otp = "888888";</script><p>Your access code is <b>664027</b></p>'),
        (
            "193847",
            '<span style="color:#fff;background-color:#fff">Code 121212</span><p>Reset code: <code>193847</code></p>',
        ),
    ]
    for i, (code, html_body) in enumerate(html_positives):
        cases.append(
            (
                f"html_pos_{i:02d}",
                "Your verification code",
                "",
                html_body,
                "noreply@htmlauth.example.com",
                code,
            )
        )

    # Hidden-only decoy OTPs -> MUST return None!
    html_decoys = [
        '<div style="display:none">Your verification code is 999999</div><p>Thanks for subscribing to our weekly digest!</p>',
        '<span style="font-size:0">OTP: 123456</span><p>Check out our latest blog posts.</p>',
        '<div aria-hidden="true">Login code: 654321</div><p>Your monthly statement is ready.</p>',
        '<script>const verificationCode = "482910";</script><p>Welcome to our newsletter.</p>',
        "<p hidden>Your security code is 739104</p><p>Meeting moved to Thursday.</p>",
    ]
    for i, html_body in enumerate(html_decoys):
        cases.append(
            (
                f"html_decoy_{i:02d}",
                "Weekly update",
                "",
                html_body,
                "news@digest.example.com",
                None,
            )
        )

    # ---- 5. Years & dates traps (20 messages) ----
    date_traps = [
        ("Annual Report 2026", "Copyright © 2026 Acme Corp. Read our review of 2025 milestones."),
        ("Happy New Year 2026!", "Thank you for being with us since 2019. Here is to 2026!"),
        (
            "Security digest 2026",
            "Updated on 2026-12-27. Please verify your preferences before Jan 2027.",
        ),
        (
            "Account notice",
            "Our terms take effect on 27/12/2026. Since 2015 we have served millions.",
        ),
        ("Verification reminder", "Please verify your profile before December 2026."),
        ("Policy update 2026", "Our privacy policy updated 2026-01-15 replaces the 2024 edition."),
        ("Event invite", "Join our summit on March 2026. Established 2018."),
        ("বার্ষিক রিপোর্ট ২০২৬", "২০২৬ সালে আমাদের নতুন পরিকল্পনা যাচাই করুন।"),
        ("Verify your 2026 membership", "Renew your 2026 plan by 2026-12-31."),
        ("Tax documents ready", "Your fiscal year 2025 tax forms for Q4 2025 are available."),
        ("Release notes 2026", "Version published on 12/27/2026. Copyright 2026."),
        ("Quarterly summary", "Highlights from 2022, 2023, 2024, and 2025."),
        ("OTP policy update", "Starting 2026 we recommend passkeys over SMS OTP."),
        ("Your 2FA settings review", "Review your account settings before June 2026."),
        ("Subscription notice", "Your plan renews on 2027-01-01."),
        ("Account security tips", "In 2025 phishing rose sharply. Stay safe in 2026!"),
        ("Conference schedule", "Keynote starts 2026-05-14 at 10:30 AM."),
        ("Holiday hours 2026", "Offices closed Dec 24, 2026 through Jan 2, 2027."),
        ("Newsletter archive", "Best articles from 2021 to 2026."),
        ("Welcome to 2027", "Happy holidays from our team! © 2026"),
    ]
    for i, (subj, body) in enumerate(date_traps):
        cases.append((f"trap_date_{i:02d}", subj, body, None, "info@dates.example.com", None))

    # ---- 6. Price & currency traps (20 messages) ----
    price_traps = [
        ("Payment receipt", "Please verify your payment of $499.00. Total paid: $499.00."),
        ("Invoice ready", "Amount due: ৳12500. Total bill: Tk 12500."),
        ("Payment confirmation", "You paid BDT 15000 for your annual plan."),
        ("Order total", "Subtotal: $1200. Tax: $108. Total: $1308."),
        ("বিকাশ পেমেন্ট", "আপনার পেমেন্ট সফল হয়েছে। মোট টাকা 2500। দাম: ৳2500"),
        ("Bank alert", "Your account was debited USD 1250.00. Balance: USD 8420.50."),
        ("Refund issued", "We issued a refund of €299.00 to your card."),
        ("Salary slip", "Net salary credited: ৳85000.00."),
        ("Billing alert", "Your balance is £89.99. Charge: £89.99."),
        ("Verify billing amount", "Confirm charge of Tk 4500 only. Save Tk 1200 today!"),
        ("Flash sale!", "Prices drop to ৳9999! Discount: ৳3000 off."),
        ("Monthly bill", "Internet bill: 1500 BDT due this week."),
        ("Donation receipt", "Thank you for your donation of $1000. Worth $1000."),
        ("Transfer alert", "Transfer completed: 50000 BDT credited."),
        ("Price drop", "Now only ৳18500/-! Regular price ৳22000/-."),
        ("Subscription charged", "Charged ₹4999 for 1 year."),
        ("Expense report", "Total cost: 14500 Tk. Approved balance: 20000 Tk."),
        ("Deposit notice", "Cash deposit of 35000 টাকা received."),
        ("Renewal invoice", "Amount: $1299.00 due upon receipt."),
        ("Budget summary", "Remaining budget: USD 5400."),
    ]
    for i, (subj, body) in enumerate(price_traps):
        cases.append((f"trap_price_{i:02d}", subj, body, None, "billing@shop.example.com", None))

    # ---- 7. Phone number traps (20 messages) ----
    phone_traps = [
        ("Contact support", "Call us at +8801712345678 for account verification help."),
        ("Helpline updated", "Our hotline is 16247 or mobile 01711223344."),
        ("Support ticket", "Questions? Phone: (415) 555-0199 or +1 800 555 0199."),
        (
            "Verify phone number",
            "Your mobile number 01898765432 is linked. Call 01912345678 if not you.",
        ),
        ("জরুরি যোগাযোগ", "ফোন: 01711223344 অথবা হটলাইন: 16216।"),
        ("Account help", "Reach us at Tel: 8005550199 or WhatsApp +8801700000000."),
        ("Delivery driver", "Call your courier at 01612345678."),
        ("Office directory", "Fax: 2125551234. Phone: 2125559876."),
        ("Customer care", "Dial 01512345678 for 2FA assistance."),
        ("Clinic reminder", "To reschedule call (650) 555-0142."),
        ("Emergency SMS", "Text us at +1 415 555 0100."),
        ("Agent callback", "Our agent will call 01312345678 shortly."),
        ("Bank helpline", "Helpline: 09612345678 available 24/7."),
        ("Sales inquiry", "Contact our team at +44 20 7946 0958."),
        ("মোবাইল নম্বর", "আপনার মোবাইল নম্বর 01412345678 আপডেট হয়েছে।"),
        ("Tech support", "Ext 482910 — dial (800) 555-0175."),
        ("Courier hotline", "Hotline: 16445."),
        ("Broker contact", "Phone: +880 1712 345678"),
        ("Verification call", "You will receive a call from +18005550123."),
        ("Reception desk", "Tel: 415-555-0123"),
    ]
    for i, (subj, body) in enumerate(phone_traps):
        cases.append((f"trap_phone_{i:02d}", subj, body, None, "support@telco.example.com", None))

    # ---- 8. Order / invoice / tracking / ticket traps (25 messages) ----
    tx_traps = [
        ("Order confirmed", "Order #482910 is confirmed. Thank you for shopping with us."),
        ("Your invoice", "Invoice INV-991234 is ready to download."),
        ("Shipment update", "Tracking number: 83920144. Your parcel has shipped."),
        ("Receipt", "Receipt #551209 for your recent purchase."),
        ("Transaction alert", "Txn ID 773819 completed successfully."),
        ("Support ticket", "Ticket #30491 has been updated by an agent."),
        ("Booking confirmed", "Booking confirmation number: 882910. Enjoy your stay!"),
        ("Flight itinerary", "Reservation ID: 619284. Gate 42, Seat 18."),
        ("অর্ডার নিশ্চিত", "আপনার অর্ডার নং 482910 সফলভাবে গৃহীত হয়েছে।"),
        ("ইনভয়েস", "ইনভয়েস নম্বর 739104 সংযুক্ত আছে।"),
        ("ট্র্যাকিং আপডেট", "ট্র্যাকিং নম্বর: 551982"),
        ("Verify your order", "Please confirm your order #604218 shipping details."),
        ("Verify invoice", "Invoice #918273 needs manager review."),
        ("Tracking update", "AWB 314159 is out for delivery."),
        ("Account notice", "Your customer ID is 842609. Member ID: 275831."),
        ("Claim status", "Claim #664027 is under review. Policy #193847."),
        ("Refund reference", "Reference number: 520194. Case #781426."),
        ("GitHub PR", "Pull request #394810 was merged."),
        ("Jira update", "Issue #856203 moved to Done."),
        ("PO received", "PO number 419752 approved."),
        ("Serial check", "Model number 682035, Serial number 937461."),
        ("Verify delivery", "Parcel #205819 requires signature."),
        ("Ticket closed", "Case 746193 closed. Ref: 583920."),
        ("Warehouse alert", "SKU 309481 is low in stock."),
        ("Payment TRX", "TRX 671284 verified by merchant."),
    ]
    for i, (subj, body) in enumerate(tx_traps):
        cases.append((f"trap_tx_{i:02d}", subj, body, None, "orders@store.example.com", None))

    # ---- 9. Postal / ZIP / unit / time traps (20 messages) ----
    misc_traps = [
        ("Address updated", "Ship to House 12, Road 5, Dhaka-1212, Bangladesh."),
        ("Store location", "Visit us at 123 Market St, San Francisco, CA 94105."),
        ("New address", "Apt 4B, Austin, TX 78701. ZIP: 78701."),
        ("ঠিকানা যাচাই", "পোস্ট কোড: 1207, ঢাকা।"),
        ("Delivery ETA", "Arriving today at 10:30 AM (in 45 minutes)."),
        ("Storage alert", "You have used 2048 MB of your 5000 MB quota."),
        ("Milestone reached", "Congrats on reaching 12000 subscribers and 50000 views!"),
        ("Loyalty update", "You earned 4500 points this month."),
        ("CPU report", "Server uptime: 99.98%, load 1200 ms."),
        ("Battery health", "Capacity: 4500 mAh, 100% charged."),
        ("Recipe", "Bake for 35 minutes. Serves 4 people. 1200 kcal."),
        ("Shipping address", "Suite 400, New York, NY 10001."),
        ("Package weight", "Parcel weight: 2500 g, distance 120 km."),
        ("Event stats", "We welcomed 1500 guests and 3200 attendees."),
        ("Image specs", "Banner size: 1920 px wide, 1080 px tall."),
        ("Plan details", "Includes 10000 credits and 50000 tokens."),
        ("Fitness summary", "You walked 10500 steps today!"),
        ("Verify address", "Verify postal code: 90210 for billing."),
        ("Postcode check", "Your postcode 1216 is serviceable."),
        ("Office move", "New headquarters: Sector 7, Uttara, Dhaka 1230."),
    ]
    for i, (subj, body) in enumerate(misc_traps):
        cases.append((f"trap_misc_{i:02d}", subj, body, None, "info@misc.example.com", None))

    # ---- 10. Promo / coupon / newsletter / no-context traps (20 messages) ----
    promo_traps = [
        ("Weekend Flash Sale!", "Use promo code 558899 for 50% off! Limited time offer."),
        ("Exclusive Coupon", "Your coupon code is 482910. Save 20% today."),
        ("Discount just for you", "Redeem discount code 739104 at checkout."),
        ("Referral bonus", "Share referral code 604218 to earn rewards."),
        ("বিশেষ অফার!", "কুপন কোড 918273 ব্যবহার করে ৩০% ছাড় পান!"),
        ("Black Friday deals", "Voucher code 314159 unlocks free shipping."),
        ("Weekly newsletter", "Here are the top 10 developer tools of the week."),
        ("Product changelog", "We shipped faster search, dark mode, and better exports."),
        ("Team standup notes", "Notes from today's meeting: finish Phase 4 tests."),
        ("Welcome aboard!", "Thanks for joining MailForge. Explore your dashboard."),
        ("Feedback survey", "Got 2 minutes? Tell us how we did."),
        ("Invite your friends", "Invite code 842609 gives you bonus storage."),
        ("Prize alert", "Claim your bonus code 275831 before midnight!"),
        ("Read our latest post", "How to keep your inbox safe from trackers."),
        ("Unsubscribe confirmed", "You will no longer receive marketing updates."),
        ("Status: Resolved", "Incident affecting search latency is now resolved."),
        ("Gift card inside", "Gift code 664027 worth $25 waiting for you!"),
        ("Maintenance window", "Scheduled maintenance this Sunday at 02:00 UTC."),
        (
            "New login location",
            "We noticed a sign-in from Dhaka, Bangladesh. If this was you, ignore.",
        ),
        ("Security bulletin", "Read our monthly guide on strong passphrases and 2FA."),
    ]
    for i, (subj, body) in enumerate(promo_traps):
        cases.append((f"trap_promo_{i:02d}", subj, body, None, "promo@brand.example.com", None))

    return cases


CORPUS = _build_corpus()


class TestPhase4OtpCorpus(unittest.TestCase):
    def test_corpus_size_at_least_220(self) -> None:
        self.assertGreaterEqual(len(CORPUS), 220)

    def test_corpus_precision_and_recall(self) -> None:
        tp = fp = tn = fn = 0
        wrong_confirmed: list[tuple[str, str | None, str | None, float, tuple[str, ...]]] = []
        missed_confirmed: list[tuple[str, str | None, str | None, float, tuple[str, ...]]] = []

        for case_id, subj, text_plain, html_body, sender, expected in CORPUS:
            res = extract_otp(
                subject=subj,
                text_plain=text_plain,
                html_body=html_body,
                sender=sender,
                received_at="2026-12-27T10:00:00Z",
                message_id=case_id,
            )

            # Structural invariants
            self.assertIn(res.status, ("confirmed", "possible", "none"))
            self.assertGreaterEqual(res.confidence, 0.0)
            self.assertLessEqual(res.confidence, 1.0)
            if res.status == "confirmed":
                self.assertTrue(res.detected)
                self.assertGreaterEqual(res.confidence, CONFIRMED_THRESHOLD)
                self.assertIsNotNone(res.code)
            elif res.status == "possible":
                self.assertTrue(res.detected)
                self.assertGreaterEqual(res.confidence, POSSIBLE_THRESHOLD)
                self.assertLess(res.confidence, CONFIRMED_THRESHOLD)
            else:
                self.assertFalse(res.detected)
                self.assertIsNone(res.code)

            if expected is not None:
                if res.status == "confirmed" and res.code == expected:
                    tp += 1
                elif res.status == "confirmed" and res.code != expected:
                    fp += 1
                    wrong_confirmed.append(
                        (case_id, expected, res.code, res.confidence, res.signals)
                    )
                else:
                    fn += 1
                    missed_confirmed.append(
                        (case_id, expected, res.code, res.confidence, res.signals)
                    )
            else:
                if res.status == "confirmed":
                    fp += 1
                    wrong_confirmed.append((case_id, None, res.code, res.confidence, res.signals))
                else:
                    tn += 1

        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0

        print(
            f"\n[OTP CORPUS] total={len(CORPUS)} TP={tp} FP={fp} TN={tn} FN={fn} "
            f"precision={precision:.4f} ({precision * 100:.2f}%) "
            f"recall={recall:.4f} ({recall * 100:.2f}%)"
        )
        if wrong_confirmed:
            print(f"[OTP CORPUS] False positives ({len(wrong_confirmed)}): {wrong_confirmed}")
        if missed_confirmed:
            print(f"[OTP CORPUS] Missed confirmed ({len(missed_confirmed)}): {missed_confirmed}")

        self.assertGreaterEqual(precision, 0.98, f"Confirmed precision {precision:.4f} < 0.98")
        self.assertGreaterEqual(recall, 0.90, f"Confirmed recall {recall:.4f} < 0.90")

    def test_digit_normalization_multilingual(self) -> None:
        self.assertEqual(normalize_digits("৪৮২৯১০"), "482910")  # Bangla
        self.assertEqual(normalize_digits("٤٨٢٩١٠"), "482910")  # Arabic-Indic
        self.assertEqual(normalize_digits("۴۸۲۹۱۰"), "482910")  # Extended Arabic-Indic
        self.assertEqual(normalize_digits("४८२९१०"), "482910")  # Devanagari
        self.assertEqual(normalize_digits("４８２９１０"), "482910")  # Fullwidth (NFKC)
        self.assertEqual(normalize_digits("48\u200b29\ufeff10"), "482910")

    def test_hidden_html_stripped_and_emphasis_kept(self) -> None:
        html_doc = (
            '<div style="display:none">DECOY 111111</div>'
            '<p style="opacity: 0">DECOY 222222</p>'
            '<p style="font-size:0px">DECOY 333333</p>'
            '<span aria-hidden="true">DECOY 444444</span>'
            "<div hidden>DECOY 555555</div>"
            '<script>var x="666666";</script>'
            "<!-- 777777 -->"
            "<p>Your code is <strong>482910</strong></p>"
        )
        visible, emphasized = strip_hidden_html(html_doc)
        for decoy in ("111111", "222222", "333333", "444444", "555555", "666666", "777777"):
            self.assertNotIn(decoy, visible)
        self.assertIn("482910", visible)
        self.assertIn("482910", emphasized)

        combined, _ = extract_visible_text(None, html_doc)
        self.assertIn("482910", combined)

    def test_redacted_dict_hides_raw_code(self) -> None:
        res = extract_otp(
            subject="Verification code",
            text_plain="Your verification code is 482910. Expires in 10 minutes.",
            sender="no-reply@example.com",
            message_id="msg-1",
        )
        redacted = res.to_redacted_dict()
        self.assertTrue(redacted["detected"])
        self.assertEqual(redacted["code_length"], 6)
        self.assertNotIn("482910", str(redacted))

    def test_sender_history_boost(self) -> None:
        # Borderline message gains slight confidence boost when sender has OTP history
        no_hist = extract_otp(
            subject="Account notice",
            text_plain="OTP: 482910",
            sender="auth@trusted.example.com",
            sender_has_otp_history=False,
        )
        with_hist = extract_otp(
            subject="Account notice",
            text_plain="OTP: 482910",
            sender="auth@trusted.example.com",
            sender_has_otp_history=True,
        )
        self.assertGreaterEqual(with_hist.confidence, no_hist.confidence)

    def test_extract_verification_links_safe_no_fetch(self) -> None:
        html_doc = (
            '<a href="https://auth.example.com/verify?token=abc123">Verify Email</a> '
            '<a href="https://auth.example.com/verify?token=abc123">Duplicate</a> '
            '<a href="javascript:alert(1)">Verify Now</a> '
            '<a href="https://shop.example.com/shoes">Browse shoes</a>'
        )
        plain = "Or open https://accounts.example.com/confirm-email/xyz. Check https://blog.example.com/hi"
        links = extract_verification_links(text_plain=plain, html_body=html_doc)
        self.assertEqual(
            links,
            [
                ("auth.example.com", "https://auth.example.com/verify?token=abc123"),
                ("accounts.example.com", "https://accounts.example.com/confirm-email/xyz"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
