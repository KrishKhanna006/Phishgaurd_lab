"""
data/generate_dataset.py
Generate a balanced phishing/safe email dataset for PhishGuard Lab.
Author: Krish Khanna
"""

from __future__ import annotations

import csv
import os
import random
import sys
from pathlib import Path

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

random.seed(42)
TARGET_ROWS = 2600   # slight buffer above 2500
TARGET_EACH = TARGET_ROWS // 2
OUTPUT_PATH = Path(__file__).resolve().parent / "dataset.csv"


# ---------------------------------------------------------------------------
# Template helpers
# ---------------------------------------------------------------------------

def _pick(*args):
    return random.choice(args)

def _vary(template: str, **kwargs) -> str:
    """Fill template with randomly chosen values."""
    return template.format(**kwargs)


# ---------------------------------------------------------------------------
# PHISHING templates
# ---------------------------------------------------------------------------

_BANKS_PHISH = ["SBI", "HDFC", "ICICI", "Axis Bank", "PNB", "BOI", "Canara Bank"]
_COURIER_PHISH = ["FedEx", "BlueDart", "Delhivery", "DTDC", "India Post"]
_UPI_PHISH = ["PhonePe", "Google Pay", "Paytm", "BHIM", "Amazon Pay"]
_DOMAINS_PHISH = [
    "secure-sbi-kyc.top", "hdfc-netbanking.xyz", "icici-update.tk",
    "sbi-kyc-update.top", "paypal-secure-login.xyz", "account-verify.ml",
    "secure-paypa1.xyz", "netbank-login.cf", "upi-verify-now.click",
    "amazon-india-refund.top", "google-reward.xyz", "apple-id-verify.top",
    "microsoft-security.tk", "netflix-billing.ml", "income-tax-refund.xyz",
]
_IPS_PHISH = [
    "http://192.168.4.7/login", "http://10.0.0.1/secure/bank",
    "http://172.16.0.5/verify", "http://192.168.1.100/kyc",
]

PHISHING_TEMPLATES = [

    # --- KYC / Account suspension ---
    lambda: _vary(
        "Dear {bank} Customer,\n\nYour {bank} account has been suspended due to incomplete KYC verification. "
        "To avoid permanent account closure, complete your KYC immediately.\n\n"
        "Click here: http://{domain}/kyc-update?ref=SBI{ref}\n\n"
        "Failure to comply within 24 hours will result in account termination.\n\nRegards,\n{bank} Security Team",
        bank=_pick(*_BANKS_PHISH), domain=_pick(*_DOMAINS_PHISH), ref=random.randint(10000, 99999)
    ),

    # --- OTP steal ---
    lambda: _vary(
        "Urgent: Your {upi} account requires verification.\n\n"
        "We noticed suspicious activity on your account. Please share your OTP to restore access.\n"
        "OTP: ______ (Enter above OTP at http://{domain}/verify)\n\n"
        "If you do not verify within 1 hour, your account will be blocked permanently.\n\n{upi} Support Team",
        upi=_pick(*_UPI_PHISH), domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- Lottery / reward ---
    lambda: _vary(
        "CONGRATULATIONS! You have won Rs. {amount} in our {company} Diwali Lucky Draw!\n\n"
        "You are selected as our lucky winner. Claim your prize money now!\n"
        "Visit: http://{domain}/claim?winner={ref}\n\n"
        "Limited time offer. Expires today.\nAct now to claim your reward.\n\n"
        "{company} Rewards Team",
        company=_pick("Google India", "Amazon India", "Flipkart", "Jio"),
        amount=_pick("5,00,000", "1,00,000", "2,50,000", "10,00,000"),
        domain=_pick(*_DOMAINS_PHISH), ref=random.randint(100000, 999999)
    ),

    # --- IT helpdesk credential harvest ---
    lambda: _vary(
        "Dear User,\n\nThis is a notice from the IT Helpdesk. Your email account storage has exceeded 95% capacity.\n"
        "To prevent email service disruption, please verify your credentials immediately.\n\n"
        "Username: ____________\nPassword: ____________\n\n"
        "Login here to continue: http://{domain}/it-portal/login\n\n"
        "Failure to update within 24 hours will result in account suspension.\n\nIT Department",
        domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- Income tax refund ---
    lambda: _vary(
        "Subject: Income Tax Refund of Rs.{amount} pending for PAN {pan}\n\n"
        "Dear Taxpayer,\n\nYour income tax refund of Rs.{amount} is ready for processing. "
        "Please update your bank details to receive the refund.\n\n"
        "Update now: http://{domain}/it-refund?pan={pan2}\n\n"
        "This link expires in 24 hours. Do not delay.\n\nIncome Tax Department (Unofficial)",
        amount=_pick("12,500", "8,340", "23,760", "5,120"),
        pan="ABCDE" + str(random.randint(1000, 9999)) + "F",
        pan2="ABCDE" + str(random.randint(1000, 9999)) + "F",
        domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- College IT helpdesk ---
    lambda: _vary(
        "Dear Student,\n\nYour {college} email account will expire on {date}. "
        "Please login to extend your account.\n\n"
        "Portal: http://{domain}/student-portal\nEnter your username and password to verify.\n\n"
        "If you do not verify, your account access will be terminated.\n\nIT Helpdesk\n{college}",
        college=_pick("IIT Delhi", "NIT Trichy", "VIT Vellore", "SRM University", "Manipal University"),
        date=_pick("30 November 2024", "15 December 2024", "01 January 2025"),
        domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- IP-based phishing ---
    lambda: _vary(
        "ALERT: Unusual activity detected on your {bank} Net Banking account.\n\n"
        "Login from new device detected. If this was not you, secure your account immediately.\n\n"
        "Secure your account: {ip}/secure?token={token}\n\n"
        "Reply-To: fraud-team@{domain}\n\nSBI Fraud Prevention Team",
        bank=_pick(*_BANKS_PHISH), ip=_pick(*_IPS_PHISH),
        token=random.randint(100000, 999999), domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- Courier package ---
    lambda: _vary(
        "Dear Customer,\n\nYour {courier} package (AWB: {awb}) is on hold due to incomplete address.\n"
        "Please update your delivery address and pay the customs fee of Rs.{fee}.\n\n"
        "Update here: http://{domain}/delivery?awb={awb2}\n\n"
        "Package will be returned to sender if not updated within 24 hours.\n\n{courier} Team",
        courier=_pick(*_COURIER_PHISH),
        awb=random.randint(1000000000, 9999999999),
        awb2=random.randint(1000000000, 9999999999),
        fee=_pick("199", "299", "149", "349"),
        domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- Hinglish phishing ---
    lambda: _vary(
        "Priya {name} ji,\n\nAapka {bank} account band ho jayega agar aap abhi KYC complete nahi karte.\n"
        "Turant link pe click karein: http://{domain}/kyc\n\n"
        "24 ghante ke andar KYC poori karo, warna account permanently block ho jayega.\n\n"
        "OTP share karo agar koi problem ho.\n\n{bank} Support",
        name=_pick("Kumar", "Singh", "Sharma", "Verma", "Patel"),
        bank=_pick(*_BANKS_PHISH), domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- UPI/PhonePe fraud ---
    lambda: _vary(
        "Dear {upi} User,\n\nWe have detected an unauthorised transaction of Rs.{amount} from your account.\n"
        "If this was not you, reverse the transaction immediately by clicking below.\n\n"
        "Reverse transaction: http://{domain}/reverse?txn={txn}\n\n"
        "Enter your UPI PIN to confirm reversal.\n\nAct now. This link expires in 30 minutes.\n\n"
        "{upi} Fraud Prevention",
        upi=_pick(*_UPI_PHISH), amount=_pick("4,999", "9,999", "2,500", "14,999"),
        txn=random.randint(100000000, 999999999), domain=_pick(*_DOMAINS_PHISH)
    ),

    # --- Fake job offer ---
    lambda: _vary(
        "Congratulations! You have been selected for the position of {role} at {company}.\n\n"
        "Salary: Rs.{salary} per month. Work from home. No experience required.\n\n"
        "To confirm your offer, pay a registration fee of Rs.{fee} at:\n"
        "http://{domain}/job-offer?ref={ref}\n\n"
        "Provide your PAN card, Aadhaar number, and bank details to proceed.\n\nHR Team",
        role=_pick("Data Entry Operator", "Customer Support", "Online Tutor"),
        company=_pick("Infosys BPO", "TCS iON", "Wipro BPM"),
        salary=_pick("35,000", "50,000", "28,000"),
        fee=_pick("499", "999", "1,499"),
        domain=_pick(*_DOMAINS_PHISH), ref=random.randint(1000, 9999)
    ),

    # --- Punycode / lookalike ---
    lambda: _vary(
        "Your PayPal account has been limited.\n\n"
        "We noticed some activity that seems unusual. Please confirm your information.\n"
        "Login to: https://www.paypa1.com/verify or http://xn--paypl-bsa.com/secure\n\n"
        "Enter your username, password, and credit card number to verify.\n\nPayPal Security",
    ),

    # --- AADHAAR link ---
    lambda: _vary(
        "UIDAI Notice: Your Aadhaar card is not linked with your {bank} account.\n\n"
        "As per RBI mandate, link your Aadhaar immediately to avoid account freeze.\n\n"
        "Link here: http://{domain}/aadhaar-link?ref={ref}\n"
        "Provide your 12-digit Aadhaar number and OTP.\n\n"
        "Last date: {date}. Do not ignore.\n\nUIDAI & {bank}",
        bank=_pick(*_BANKS_PHISH), domain=_pick(*_DOMAINS_PHISH),
        ref=random.randint(10000, 99999),
        date=_pick("30 Nov 2024", "15 Dec 2024", "31 Dec 2024")
    ),

    # --- Netflix / streaming ---
    lambda: _vary(
        "Your Netflix membership has been suspended.\n\n"
        "We were unable to validate your payment information for the current billing period.\n"
        "To continue enjoying Netflix, please update your payment details.\n\n"
        "Update now: http://{domain}/netflix-billing\n\n"
        "Provide your credit card number, expiry date, and CVV.\n\nNetflix Support",
        domain=_pick(*_DOMAINS_PHISH)
    ),
]


# ---------------------------------------------------------------------------
# SAFE templates
# ---------------------------------------------------------------------------

_BANKS_SAFE = ["SBI", "HDFC Bank", "ICICI Bank", "Axis Bank", "Kotak Mahindra"]
_COMPANIES_SAFE = ["Infosys", "TCS", "Wipro", "HCL Technologies", "Tech Mahindra"]

SAFE_TEMPLATES = [

    # --- Genuine bank alert ---
    lambda: _vary(
        "Dear Customer,\n\nThis is to inform you that a transaction of Rs.{amount} has been debited "
        "from your {bank} account ending {last4} on {date}.\n\n"
        "If this transaction was not made by you, please call our 24x7 helpline at 1800-{num}.\n\n"
        "Thank you for banking with us.\n\n{bank} Customer Service\n\n"
        "This is an auto-generated message. Please do not reply.",
        bank=_pick(*_BANKS_SAFE), amount=_pick("1,500", "3,200", "850", "12,000"),
        last4=random.randint(1000, 9999), date=_pick("23 Nov 2024", "22 Nov 2024"),
        num=_pick("11-2211", "22-9988", "00-3366")
    ),

    # --- OTP from real bank (legitimate) ---
    lambda: _vary(
        "Your OTP for {bank} Net Banking transaction is {otp}. "
        "This OTP is valid for 10 minutes. Do NOT share this OTP with anyone, "
        "including {bank} officials. {bank} never asks for OTP.\n\n"
        "If you did not initiate this transaction, call 1800-{num} immediately.",
        bank=_pick(*_BANKS_SAFE), otp=random.randint(100000, 999999),
        num=_pick("11-2211", "22-9988", "00-3366")
    ),

    # --- Meeting invite ---
    lambda: _vary(
        "Hi {name},\n\nYou are invited to join the {meeting} meeting scheduled for {date} at {time}.\n\n"
        "Agenda:\n- {item1}\n- {item2}\n- {item3}\n\n"
        "Zoom link: https://zoom.us/j/{id}\n\nPlease confirm your attendance by replying to this email.\n\n"
        "Best regards,\n{sender}",
        name=_pick("Rahul", "Priya", "Amit", "Sneha"),
        meeting=_pick("Weekly Standup", "Sprint Review", "Client Sync", "Team Retrospective"),
        date=_pick("25 Nov 2024", "26 Nov 2024", "27 Nov 2024"),
        time=_pick("10:00 AM", "2:00 PM", "11:30 AM"),
        item1=_pick("Project status update", "Sprint goals review"),
        item2=_pick("Blockers discussion", "Client feedback"),
        item3=_pick("Action items", "Next steps"),
        id=random.randint(80000000000, 99999999999),
        sender=_pick("Rohit Kumar", "Meena Sharma", "Suresh Nair")
    ),

    # --- Newsletter ---
    lambda: _vary(
        "Hello,\n\nWelcome to the {month} edition of the {company} newsletter.\n\n"
        "In this issue:\n1. {news1}\n2. {news2}\n3. {news3}\n\n"
        "Read more on our official website: https://www.{co_domain}.com/blog\n\n"
        "To unsubscribe, click here: https://www.{co_domain}.com/unsubscribe\n\n"
        "Best regards,\nThe {company} Team",
        month=_pick("November", "October", "December"),
        company=_pick(*_COMPANIES_SAFE),
        news1=_pick("Q3 earnings report released", "New product launch announced"),
        news2=_pick("Employee spotlight: Meet our team", "CSR initiative update"),
        news3=_pick("Upcoming events and webinars", "Technology trends 2024"),
        co_domain=_pick("infosys", "tcs", "wipro", "hcl")
    ),

    # --- HR onboarding ---
    lambda: _vary(
        "Dear {name},\n\nWelcome to {company}! We are thrilled to have you join our team as {role}.\n\n"
        "Your joining date is {date}. Please report to {office} at 9:00 AM.\n\n"
        "Documents to bring:\n- Original educational certificates\n- Aadhaar card copy\n- PAN card copy\n"
        "- 2 passport photos\n- Previous employment letters\n\n"
        "For queries, contact HR at hr@{co_domain}.com or call +91-{phone}.\n\n"
        "Looking forward to seeing you!\n\nHR Department, {company}",
        name=_pick("Rohit", "Anjali", "Vikram", "Pooja"),
        company=_pick(*_COMPANIES_SAFE),
        role=_pick("Software Engineer", "Business Analyst", "Data Scientist"),
        date=_pick("2 December 2024", "9 December 2024"),
        office=_pick("Bangalore HQ", "Pune Office", "Chennai Campus"),
        co_domain=_pick("infosys", "tcs", "wipro"),
        phone=str(random.randint(8000000000, 9999999999))
    ),

    # --- Real bank statement ---
    lambda: _vary(
        "Dear {name},\n\nYour {bank} account statement for the period {period} is now available.\n\n"
        "Account Number: XXXX XXXX XXXX {last4}\n"
        "Opening Balance: Rs.{open_bal}\n"
        "Closing Balance: Rs.{close_bal}\n"
        "Total Credits: Rs.{credits}\nTotal Debits: Rs.{debits}\n\n"
        "To view your detailed statement, log in to {bank} Net Banking at https://www.{bank_domain}.com\n\n"
        "This is a system-generated email. Please do not reply.\n\n{bank} Customer Care",
        name=_pick("Suresh", "Kamala", "Rajesh", "Deepa"),
        bank=_pick(*_BANKS_SAFE),
        period=_pick("October 2024", "September 2024"),
        last4=random.randint(1000, 9999),
        open_bal=_pick("15,340.00", "8,920.50", "42,100.00"),
        close_bal=_pick("12,840.00", "11,420.50", "38,500.00"),
        credits=_pick("20,000.00", "15,000.00", "10,500.00"),
        debits=_pick("22,500.00", "12,500.00", "14,100.00"),
        bank_domain=_pick("sbi.co", "hdfcbank", "icicibank")
    ),

    # --- Tricky: bank password reset (legit) ---
    lambda: _vary(
        "Dear Customer,\n\nWe received a request to reset your {bank} Net Banking password.\n\n"
        "If you made this request, click the link below (valid for 30 minutes):\n"
        "https://www.{bank_domain}.com/netbanking/reset?token={token}\n\n"
        "If you did NOT make this request, ignore this email. Your password remains unchanged.\n"
        "For security, never share your password or OTP with anyone.\n\n"
        "Contact us: 1800-{num} (24x7 Toll Free)\n\n{bank} Customer Care",
        bank=_pick(*_BANKS_SAFE),
        bank_domain=_pick("sbi.co", "hdfcbank", "icicibank"),
        token="".join(random.choices("abcdef0123456789", k=32)),
        num=_pick("11-2211", "22-9988", "00-3366")
    ),

    # --- College admission ---
    lambda: _vary(
        "Dear {name},\n\nCongratulations! We are pleased to inform you that you have been selected for "
        "admission to {program} at {college} for the academic year 2024-25.\n\n"
        "Merit Rank: {rank}\nCategory: {cat}\n\n"
        "Please complete your admission formalities by {date} at the Admissions Office.\n"
        "Documents required are listed on our website: https://www.{college_domain}.ac.in/admissions\n\n"
        "Helpline: admissions@{college_domain}.ac.in\n\nDirector of Admissions\n{college}",
        name=_pick("Arjun", "Divya", "Kunal", "Riya"),
        program=_pick("B.Tech CSE", "M.Tech Data Science", "MBA Technology"),
        college=_pick("IIT Bombay", "NIT Surathkal", "BITS Pilani", "DTU Delhi"),
        rank=random.randint(1, 500),
        cat=_pick("General", "OBC-NCL", "SC", "ST"),
        date=_pick("5 December 2024", "10 December 2024"),
        college_domain=_pick("iitb", "nitk", "bits-pilani", "dtu")
    ),

    # --- Job rejection (tricky safe) ---
    lambda: _vary(
        "Dear {name},\n\nThank you for your interest in the {role} position at {company} "
        "and for taking the time to interview with our team.\n\n"
        "After careful consideration, we regret to inform you that we will not be moving forward "
        "with your application at this time. We were impressed with your background, and this was "
        "a very competitive process.\n\n"
        "We encourage you to apply for future openings at https://careers.{co_domain}.com\n\n"
        "Best wishes,\n{hr} | Talent Acquisition\n{company}",
        name=_pick("Rahul", "Priya", "Arun", "Nisha"),
        role=_pick("Software Engineer", "Data Analyst", "Product Manager"),
        company=_pick(*_COMPANIES_SAFE),
        co_domain=_pick("infosys", "tcs", "wipro"),
        hr=_pick("Meena Sharma", "Suresh Pillai", "Kavita Singh")
    ),

    # --- UPI transaction confirmation (legit) ---
    lambda: _vary(
        "UPI Transaction Alert\n\n"
        "Rs.{amount} has been sent to {receiver} ({upi_id}) via {upi_app}.\n\n"
        "Transaction ID: {txn}\nDate: {date}\nTime: {time}\n\n"
        "If you did not authorise this transaction, contact your bank immediately at 1800-{num}.\n\n"
        "Do not share your UPI PIN with anyone, including bank officials.",
        amount=_pick("500", "1,200", "250", "3,000"),
        receiver=_pick("Ravi Kumar", "Priya Stores", "College Canteen"),
        upi_id=_pick("ravi@oksbi", "priya@paytm", "canteen@kotak"),
        upi_app=_pick("BHIM UPI", "PhonePe", "Google Pay"),
        txn="TXN" + str(random.randint(100000000000, 999999999999)),
        date=_pick("23 Nov 2024", "22 Nov 2024"),
        time=_pick("10:34 AM", "03:21 PM", "08:15 PM"),
        num=_pick("11-2211", "22-9988")
    ),

    # --- Office365 / Google Workspace legit notification ---
    lambda: _vary(
        "Hi {name},\n\n{sender} has shared a {doc_type} with you: '{doc_name}'\n\n"
        "To view the document, click here:\nhttps://docs.google.com/document/d/{doc_id}/view\n\n"
        "Or open Google Drive at https://drive.google.com\n\n"
        "You received this email because {sender} shared a file with your Google account.\n\n"
        "Google Drive Team",
        name=_pick("Rahul", "Sneha", "Ajay"),
        sender=_pick("Rohit Kumar", "Prof. Sharma", "Team Lead"),
        doc_type=_pick("document", "spreadsheet", "presentation"),
        doc_name=_pick("Q4 Report", "Project Plan", "Meeting Notes", "Budget 2025"),
        doc_id="".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=20))
    ),

    # --- IRCTC booking confirmation ---
    lambda: _vary(
        "Dear {name},\n\nYour railway ticket booking is confirmed.\n\n"
        "PNR Number: {pnr}\nTrain: {train_name} ({train_no})\n"
        "From: {from_station} → To: {to_station}\n"
        "Date of Journey: {date}\nClass: {cls}\n"
        "Passengers: {passengers}\n\n"
        "Manage your booking at: https://www.irctc.co.in/nget/train-search\n\n"
        "Thank you for choosing IRCTC.\n\nIRCTC e-Ticketing Service",
        name=_pick("Suresh", "Priya", "Mahesh"),
        pnr=random.randint(2000000000, 2999999999),
        train_name=_pick("Rajdhani Express", "Shatabdi Express", "Duronto"),
        train_no=random.randint(10000, 22999),
        from_station=_pick("NDLS", "BCT", "MAS", "HWH"),
        to_station=_pick("PUNE", "BNC", "VSKP", "CSTM"),
        date=_pick("25 Nov 2024", "1 Dec 2024"),
        cls=_pick("3A", "2A", "CC", "SL"),
        passengers="1 Adult"
    ),
]


# ---------------------------------------------------------------------------
# Noise / variation functions
# ---------------------------------------------------------------------------

def _add_noise(text: str) -> str:
    """Add slight noise: extra spaces, minor typos, case variation."""
    if random.random() < 0.3:
        text = text.replace(". ", ".  ", 1)
    if random.random() < 0.2:
        words = text.split()
        if len(words) > 5:
            idx = random.randint(0, len(words) - 1)
            words[idx] = words[idx].upper()
        text = " ".join(words)
    return text


def _generate_phishing(n: int) -> list:
    rows = []
    for i in range(n):
        fn = PHISHING_TEMPLATES[i % len(PHISHING_TEMPLATES)]
        try:
            text = fn()
        except Exception:
            text = PHISHING_TEMPLATES[0]()
        text = _add_noise(text)
        rows.append({"text": text, "label": 1})
    return rows


def _generate_safe(n: int) -> list:
    rows = []
    for i in range(n):
        fn = SAFE_TEMPLATES[i % len(SAFE_TEMPLATES)]
        try:
            text = fn()
        except Exception:
            text = SAFE_TEMPLATES[0]()
        text = _add_noise(text)
        rows.append({"text": text, "label": 0})
    return rows


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def build_dataset(output_path: Path = OUTPUT_PATH) -> Path:
    """Build and save the dataset CSV.

    Parameters
    ----------
    output_path : Path
        Where to save the CSV.

    Returns
    -------
    Path
        Path to the saved CSV.
    """
    phish_rows = _generate_phishing(TARGET_EACH)
    safe_rows = _generate_safe(TARGET_EACH)

    all_rows = phish_rows + safe_rows
    random.shuffle(all_rows)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"])
        writer.writeheader()
        writer.writerows(all_rows)

    print(f"[generate_dataset] Saved {len(all_rows)} rows to {output_path}")
    print(f"  Phishing: {sum(r['label'] == 1 for r in all_rows)}")
    print(f"  Safe    : {sum(r['label'] == 0 for r in all_rows)}")
    return output_path


def load_user_csv(csv_path: str) -> list:
    """Load an external user-provided CSV with 'text' and 'label' columns.

    Parameters
    ----------
    csv_path : str
        Path to the user CSV file.

    Returns
    -------
    list[dict]
        List of {"text": str, "label": int} dicts.
    """
    rows = []
    with open(csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            if "text" in row and "label" in row:
                rows.append({"text": str(row["text"]), "label": int(row["label"])})
    return rows


if __name__ == "__main__":
    build_dataset()
