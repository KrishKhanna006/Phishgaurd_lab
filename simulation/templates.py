"""
simulation/templates.py
Customizable phishing templates across difficulty tiers.
Author: Krish Khanna

SAFETY NOTE:
All simulation links and senders strictly use non-routable, reserved domains
per RFC 2606 (.invalid, .test, .example). No live routable domains or mailservers.
"""

from __future__ import annotations

import random
from typing import Dict, List

# ---------------------------------------------------------------------------
# Template definitions across 7 categories and 3 difficulty tiers
# ---------------------------------------------------------------------------

TEMPLATES: Dict[str, Dict[str, List[Dict]]] = {
    "bank_alert": {
        "easy": [
            {
                "subject": "URGENT ACTION REQURD: Your SBI Account is Suspended!!",
                "sender": "alerts@sbi-security-verify.test",
                "body": (
                    "Dear Costomer,\n\n"
                    "Your Bank Account has been BLOCKED due to suspicious activities!! "
                    "You must verify your identity immediately within 24 hours.\n\n"
                    "Click here to unblock: http://sbi-security-verify.test/login?action=unblock\n\n"
                    "Enter your ATM PIN and Netbanking password to restore access.\n\n"
                    "Regards,\nBank Security Team"
                ),
                "red_flags": [
                    "Obvious spelling errors ('REQURD', 'Costomer')",
                    "Artificial high-urgency threats ('BLOCKED', 'immediately within 24 hours')",
                    "Requests sensitive credentials directly (ATM PIN, password)",
                    "Non-routable test domain mimicking bank ('sbi-security-verify.test')",
                    "Non-HTTPS insecure link (http://)",
                ],
            }
        ],
        "medium": [
            {
                "subject": "Security Alert: Unusual sign-in attempt on your HDFC NetBanking",
                "sender": "no-reply@hdfcbank-security.example",
                "body": (
                    "Dear Valued Customer,\n\n"
                    "We detected a sign-in to your HDFC NetBanking from an unrecognized device in Pune on 23 Nov 2024.\n\n"
                    "If this was not you, please secure your account immediately:\n"
                    "https://hdfcbank-security.example/account/verify?token=948210\n\n"
                    "Failure to confirm your credentials within 24 hours will temporarily limit transactions.\n\n"
                    "Sincerely,\nHDFC Bank Security Team"
                ),
                "red_flags": [
                    "Lookalike domain ('hdfcbank-security.example' vs official hdfcbank.com)",
                    "Urgency mechanism threatening transaction limits within 24 hours",
                    "Direct verification link asking for credential confirmation",
                    "Generic greeting ('Valued Customer') instead of account holder name",
                ],
            }
        ],
        "hard": [
            {
                "subject": "Quarterly Security Verification - Reference #SB-8921-A",
                "sender": "compliance-alerts@onlinesbi.example",
                "body": (
                    "Dear Account Holder,\n\n"
                    "As part of our mandated quarterly regulatory review, please ensure your contact "
                    "information and communication preferences on file are up to date.\n\n"
                    "You may review your current settings through the secure portal link below:\n"
                    "https://profile-review.onlinesbi.example/preferences?session=89210-KYC\n\n"
                    "If your records are already verified for this quarter, no further action is required.\n\n"
                    "Thank you for banking with State Bank of India.\n"
                    "Consumer Banking Operations"
                ),
                "red_flags": [
                    "Subtle subdomain spoofing ('profile-review.onlinesbi.example')",
                    "Tone is neutral and formal with no overt aggressive threats",
                    "Mimics legitimate compliance check to lower employee suspicion",
                    "Still directs user to an external non-standard domain instead of official banking portal",
                ],
            }
        ],
    },
    "courier_failure": {
        "easy": [
            {
                "subject": "PACKAGE DELIVERY FAILED!! Pay Rs 149 customs fee now",
                "sender": "delivery@bluedart-express-notice.test",
                "body": (
                    "Dear Sir/Madam,\n\n"
                    "Your BlueDart courier with AWB #9482104521 could not be deliverd today due to wrong address.\n"
                    "To reshedule delivery, pay mandatory re-delivery fee of Rs 149.\n\n"
                    "Pay now: http://bluedart-express-notice.test/pay-fee?awb=9482104521\n\n"
                    "If not paid within 12 hours package will be DESTROYED!\n\n"
                    "BlueDart Courier"
                ),
                "red_flags": [
                    "Spelling mistakes ('deliverd', 'reshedule')",
                    "Extreme artificial consequence ('package will be DESTROYED!')",
                    "Requests unexpected online fee via unverified link",
                    "Suspicious test domain ('bluedart-express-notice.test')",
                ],
            }
        ],
        "medium": [
            {
                "subject": "Delivery Exception: Consignment AWB-8392100 pending address update",
                "sender": "tracking@delhivery-support.example",
                "body": (
                    "Hello,\n\n"
                    "Your shipment (Tracking ID: DLHV-8392100) arrived at the regional hub but has an incomplete street address.\n\n"
                    "Please review and confirm your delivery details within 24 hours to ensure timely dispatch:\n"
                    "https://delhivery-support.example/track?awb=DLHV-8392100\n\n"
                    "Thank you for choosing Delhivery.\n"
                    "Customer Care Department"
                ),
                "red_flags": [
                    "Lookalike domain ('delhivery-support.example')",
                    "Generic greeting without customer name",
                    "Creates urgency around parcel hold",
                ],
            }
        ],
        "hard": [
            {
                "subject": "Internal Corporate Dispatch: Package waiting at reception (Ref #CR-4401)",
                "sender": "mailroom@corporate-dispatch.example",
                "body": (
                    "Good afternoon,\n\n"
                    "A courier package addressed to you from our logistics vendor has arrived at the central mailroom facility.\n\n"
                    "Please confirm whether you prefer desk delivery or collection from Tower B reception:\n"
                    "https://mailroom.corporate-dispatch.example/dispatch-options?id=CR-4401\n\n"
                    "Kind regards,\n"
                    "Facilities & Mailroom Operations"
                ),
                "red_flags": [
                    "Contextual enterprise lure targeting employees expecting internal documents",
                    "Clean corporate layout and polite tone",
                    "External non-standard portal link for an internal office action",
                ],
            }
        ],
    },
    "password_reset": {
        "easy": [
            {
                "subject": "PASSWORD EXPIRED!! Change your login password now",
                "sender": "admin@password-reset-portal.test",
                "body": (
                    "Attention User,\n\n"
                    "Your corporate password will EXPIRE TODAY! You must reset password right now or you get locked out.\n\n"
                    "Click: http://password-reset-portal.test/reset?user=you\n"
                    "Enter your current password and new password.\n\n"
                    "Do not wait.\n"
                    "IT Helpdesk"
                ),
                "red_flags": [
                    "Aggressive punctuation and uppercase urgency",
                    "Directly asks for current password",
                    "Unsecured HTTP link with suspicious test domain",
                    "No organizational identity specified",
                ],
            }
        ],
        "medium": [
            {
                "subject": "Action Required: Microsoft 365 Password Expiration Notice",
                "sender": "helpdesk@microsoft365-security.example",
                "body": (
                    "Dear User,\n\n"
                    "In accordance with corporate security policy, your Microsoft 365 account password is scheduled to expire in 2 days.\n\n"
                    "To retain your existing credentials or set a new password, visit the single sign-on portal below:\n"
                    "https://microsoft365-security.example/adfs/ls/idp?user=employee\n\n"
                    "If no action is taken, your remote access may be interrupted.\n\n"
                    "Global IT Identity Team"
                ),
                "red_flags": [
                    "Impersonates Microsoft 365 / Corporate SSO",
                    "Fake domain mimicking authentication service ('microsoft365-security.example')",
                    "Subtle urgency regarding remote access disruption",
                ],
            }
        ],
        "hard": [
            {
                "subject": "Security notification: Single Sign-On session re-authentication required",
                "sender": "identity-protection@auth-sso.example",
                "body": (
                    "Hello,\n\n"
                    "Our identity management system noticed that your authentication token has been active across multiple devices for over 30 days.\n\n"
                    "To maintain seamless access to internal cloud resources, please re-authenticate your session:\n"
                    "https://auth-sso.example/login/renew?prompt=login\n\n"
                    "This automated security check helps safeguard enterprise accounts from stale session misuse.\n\n"
                    "Information Security Operations"
                ),
                "red_flags": [
                    "Plausible technical terminology ('identity management', 'session token')",
                    "No obvious threats, framed as a best-practice security renewal",
                    "Credential harvesting link disguised as a standard SSO renewal",
                ],
            }
        ],
    },
    "kyc_update": {
        "easy": [
            {
                "subject": "KYC PENDING: Link Aadhaar and PAN Card or account closed",
                "sender": "kyc-dept@rbi-kyc-update.test",
                "body": (
                    "Dear Customer,\n\n"
                    "Aapka bank account band ho jayega agar aapne turant KYC update nahi kiya.\n"
                    "Upload your Aadhaar number, PAN card copy and bank account details here:\n"
                    "http://rbi-kyc-update.test/kyc\n\n"
                    "Last date is today. OTP share karo verify karne ke liye.\n\n"
                    "RBI KYC Cell"
                ),
                "red_flags": [
                    "Hinglish urgency ('band ho jayega', 'turant')",
                    "Directly asks to share OTP",
                    "Claims RBI handles direct customer KYC (RBI is regulator, not retail bank)",
                    "Insecure HTTP link on .test domain",
                ],
            }
        ],
        "medium": [
            {
                "subject": "Mandatory KYC Re-validation Notice for Savings Account",
                "sender": "kyc.support@icicibank-kyc.example",
                "body": (
                    "Dear Customer,\n\n"
                    "As per latest banking guidelines, periodic re-validation of Know Your Customer (KYC) "
                    "records is mandatory for your account ending in registered records.\n\n"
                    "Complete digital KYC verification online through our secure link:\n"
                    "https://icicibank-kyc.example/digital-kyc/verify\n\n"
                    "Avoid branch visits by completing verification within 48 hours.\n\n"
                    "ICICI Bank Compliance Team"
                ),
                "red_flags": [
                    "Lookalike domain ('icicibank-kyc.example')",
                    "Implies branch disruption or account restriction",
                    "Generic customer greeting",
                ],
            }
        ],
        "hard": [
            {
                "subject": "Statutory Annual Regulatory Compliance - Document Verification (Ref #DOC-2024)",
                "sender": "regulatory-desk@bank-compliance.example",
                "body": (
                    "Dear Account Holder,\n\n"
                    "Under the revised Master Direction on KYC issued by the banking regulator, "
                    "institutions are required to refresh risk-categorized customer dossiers periodically.\n\n"
                    "Please review the status of your submitted documentation in our self-service portal:\n"
                    "https://portal.bank-compliance.example/kyc-review\n\n"
                    "Should your documents already be current, your portal status will display 'Compliant'.\n\n"
                    "Best regards,\n"
                    "Statutory Compliance Operations"
                ),
                "red_flags": [
                    "High-level regulatory phrasing ('Master Direction on KYC', 'risk-categorized customer dossiers')",
                    "Very clean presentation and reasonable tone",
                    "Directs to a generalized third-party portal domain ('bank-compliance.example')",
                ],
            }
        ],
    },
    "lottery_reward": {
        "easy": [
            {
                "subject": "CONGRATS!! You won Rs 10,00,000 in Diwali Mega Draw!!",
                "sender": "winner@google-lottery-india.test",
                "body": (
                    "LUCKY WINNER!\n\n"
                    "Your email was selected for first prize in Google Diwali Lucky Draw 2024!\n"
                    "Win amount: Rs 10,00,000.\n\n"
                    "Claim your cash prize now: http://google-lottery-india.test/claim-prize\n"
                    "Pay only Rs 499 processing charge to claim immediately.\n\n"
                    "Offer expires today! Jaldi karo.\n"
                    "Google Rewards"
                ),
                "red_flags": [
                    "Unsolicited massive cash prize",
                    "Advance fee fraud ('Pay only Rs 499 processing charge')",
                    "Hinglish urgency ('Jaldi karo')",
                    "Excessive exclamation marks and caps",
                ],
            }
        ],
        "medium": [
            {
                "subject": "Gift Voucher Confirmation: Claim your Amazon India Diwali Reward Points",
                "sender": "rewards@amazon-india-rewards.example",
                "body": (
                    "Dear Shopper,\n\n"
                    "You have accumulated 2,450 Amazon reward points valued at Rs. 2,450 from your recent purchases.\n"
                    "These points will expire on 30 November 2024 if unredeemed.\n\n"
                    "Convert your points to gift vouchers here:\n"
                    "https://amazon-india-rewards.example/redeem?ref=AMZ-99210\n\n"
                    "Happy Shopping!\n"
                    "Amazon India Rewards Team"
                ),
                "red_flags": [
                    "Fake brand domain ('amazon-india-rewards.example')",
                    "Artificial deadline lure ('points will expire on 30 November')",
                    "Lure tied to moderate realistic amounts (Rs 2,450) to appear credible",
                ],
            }
        ],
        "hard": [
            {
                "subject": "Corporate Wellness & Performance Recognition - Spot Award (Emp ID verified)",
                "sender": "recognition@employee-rewards-hub.example",
                "body": (
                    "Hi there,\n\n"
                    "Congratulations! Your contribution has been recognized as part of this quarter's "
                    "peer recognition and employee spot awards program.\n\n"
                    "A curated gift voucher catalog has been unlocked for your corporate account:\n"
                    "https://employee-rewards-hub.example/catalog/redeem?session=CORP-AWD\n\n"
                    "Please select your preferred option before the end of the current evaluation cycle.\n\n"
                    "Warm regards,\n"
                    "People & Culture Team"
                ),
                "red_flags": [
                    "Appeals to workplace vanity and employee recognition",
                    "Polite, authentic corporate HR tone",
                    "Uses an external third-party reward URL rather than enterprise intranet",
                ],
            }
        ],
    },
    "it_helpdesk": {
        "easy": [
            {
                "subject": "IT SUPPORT: Mailbox quota reached 99% - Verify immediately",
                "sender": "admin@it-helpdesk-support.test",
                "body": (
                    "Dear Employee,\n\n"
                    "Your mailbox has exceeded 99% of storage capacity. You will not receive any new emails.\n"
                    "Click here to expand your storage for free:\n"
                    "http://it-helpdesk-support.test/mailbox/upgrade\n\n"
                    "Enter your email and current password to verify.\n\n"
                    "IT Admin"
                ),
                "red_flags": [
                    "Classic mailbox quota scare tactic",
                    "Directly asks for email password",
                    "Suspicious domain and insecure HTTP link",
                ],
            }
        ],
        "medium": [
            {
                "subject": "VPN Gateway Update: Action required for hybrid remote workers",
                "sender": "servicedesk@corporate-vpn-access.example",
                "body": (
                    "Dear Colleagues,\n\n"
                    "The enterprise remote access VPN endpoint is migrating to a high-capacity cluster this weekend.\n\n"
                    "To prevent VPN client disconnection on Monday, please verify your remote credentials:\n"
                    "https://corporate-vpn-access.example/vpn/config-sync\n\n"
                    "If you experience issues, open a ticket with IT Support.\n\n"
                    "Infrastructure Operations Team"
                ),
                "red_flags": [
                    "Targets remote workers with plausible infrastructure update narrative",
                    "External non-VPN domain ('corporate-vpn-access.example')",
                    "Deadline urgency tied to 'this weekend' / 'Monday'",
                ],
            }
        ],
        "hard": [
            {
                "subject": "Scheduled IT Maintenance: Multi-Factor Authentication (MFA) Certificate Rotation",
                "sender": "infosec-operations@internal-it-portal.example",
                "body": (
                    "Good morning,\n\n"
                    "As part of our annual root certificate rotation for enterprise MFA tokens, "
                    "users enrolled in hardware or software authenticator apps must synchronize their profile token.\n\n"
                    "Kindly verify that your authenticator profile is synchronized via the internal maintenance console:\n"
                    "https://mfa-sync.internal-it-portal.example/token-refresh\n\n"
                    "This proactive check ensures uninterrupted access to work applications.\n\n"
                    "Thank you,\n"
                    "Enterprise Information Security Team"
                ),
                "red_flags": [
                    "Highly convincing cybersecurity jargon ('MFA certificate rotation', 'root certificate rotation')",
                    "Appears to be a security best practice, deceiving even tech-savvy staff",
                    "Fake domain mimicking internal IT portal ('internal-it-portal.example')",
                ],
            }
        ],
    },
    "upi_payment": {
        "easy": [
            {
                "subject": "PAYTM REFUND: Unclaimed Rs 3,500 pending transfer",
                "sender": "refunds@paytm-cashback-desk.test",
                "body": (
                    "Dear User,\n\n"
                    "You have an unclaimed cashback of Rs 3,500 pending in your Paytm wallet.\n"
                    "Click to claim in bank account: http://paytm-cashback-desk.test/claim\n\n"
                    "Enter your UPI ID and UPI PIN to receive money.\n"
                    "Offer expires in 15 minutes! Turant karo.\n\n"
                    "Paytm Payments"
                ),
                "red_flags": [
                    "Asks for UPI PIN to receive money (UPI PIN is ONLY needed to SEND money, never to receive)",
                    "Urgency mechanism ('15 minutes! Turant karo')",
                    "Unsecured link on .test domain",
                ],
            }
        ],
        "medium": [
            {
                "subject": "PhonePe Alert: Disputed transaction Rs 4,999 on your account",
                "sender": "dispute-resolution@phonepe-support.example",
                "body": (
                    "Dear PhonePe User,\n\n"
                    "A payment of Rs 4,999 to 'Global Tech Retail' is currently in holding status due to a reported dispute.\n\n"
                    "If you did not authorize this payment, cancel and reverse it within 30 minutes:\n"
                    "https://phonepe-support.example/dispute/cancel?txn=PP-994821\n\n"
                    "Failure to respond will release the funds.\n\n"
                    "PhonePe Trust & Safety"
                ),
                "red_flags": [
                    "False panic regarding an unauthorized debit",
                    "30-minute artificial time pressure",
                    "Lookalike fake domain ('phonepe-support.example')",
                ],
            }
        ],
        "hard": [
            {
                "subject": "Vendor Payment Advice: Invoice #INV-2024-881 Payment Confirmation Needed",
                "sender": "finance-accounts@vendor-billing-portal.example",
                "body": (
                    "Hello,\n\n"
                    "Please find attached payment remittance advice for recent corporate vendor services rendered.\n\n"
                    "Kindly confirm whether banking reconciliation details match your departmental ledger before final NEFT release:\n"
                    "https://billing.vendor-billing-portal.example/remittance-review?inv=881\n\n"
                    "Thank you,\n"
                    "Finance & Accounts Payable"
                ),
                "red_flags": [
                    "Tailored for finance, procurement, and operations staff",
                    "Mimics standard corporate accounts payable workflow",
                    "External billing portal link for an internal review process",
                ],
            }
        ],
    },
}
