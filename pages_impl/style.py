"""
pages_impl/style.py
Enhanced CSS styling injection for PhishGuard Lab Streamlit interface.
Author: Krish Khanna
"""

import streamlit as st


def inject_css():
    """Inject polished dark-mode CSS styles into the Streamlit session."""
    css = """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=Poppins:wght@500;600;700;800&display=swap');

    /* Global Typography */
    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        color: #f8fafc;
    }

    h1, h2, h3, h4, .hero-title {
        font-family: 'Poppins', sans-serif !important;
        font-weight: 700;
        letter-spacing: -0.02em;
    }

    /* Hide default Streamlit clutter, menu, and Deploy button while keeping sidebar expand/collapse arrow */
    #MainMenu,
    [data-testid="stMainMenu"],
    footer,
    [data-testid="stFooter"],
    .stDeployButton,
    .stAppDeployButton,
    [data-testid="stDeployButton"],
    [data-testid="stAppDeployButton"],
    [data-testid="stToolbarActions"],
    [data-testid="stHeaderActionElements"],
    [data-testid="stStatusWidget"],
    [data-testid="stDecoration"] {
        display: none !important;
        visibility: hidden !important;
    }

    /* Keep header & toolbar transparent and non-blocking so sidebar reopen arrow (>>) works cleanly */
    header,
    [data-testid="stHeader"],
    [data-testid="stToolbar"] {
        background: transparent !important;
        background-color: transparent !important;
        pointer-events: none !important;
    }

    button[data-testid="stExpandSidebarButton"],
    [data-testid="stExpandSidebarButton"],
    [data-testid="collapsedControl"],
    [data-testid="stSidebarCollapsedControl"] {
        visibility: visible !important;
        display: inline-flex !important;
        align-items: center !important;
        justify-content: center !important;
        pointer-events: auto !important;
        background-color: #111a2e !important;
        border: 1px solid rgba(34, 211, 238, 0.5) !important;
        border-radius: 8px !important;
        color: #22d3ee !important;
        padding: 4px 8px !important;
        box-shadow: 0 2px 10px rgba(0, 0, 0, 0.35) !important;
    }
    button[data-testid="stExpandSidebarButton"]:hover,
    [data-testid="stExpandSidebarButton"]:hover,
    [data-testid="collapsedControl"]:hover {
        background-color: rgba(34, 211, 238, 0.18) !important;
        border-color: #22d3ee !important;
    }
    [data-testid="stExpandSidebarButton"] svg,
    [data-testid="stExpandSidebarButton"] span,
    [data-testid="stSidebarCollapseButton"] svg,
    [data-testid="stSidebarCollapseButton"] span {
        color: #22d3ee !important;
        fill: #22d3ee !important;
    }
    [data-testid="stSidebarCollapseButton"],
    button[data-testid="stSidebarCollapseButton"] {
        visibility: visible !important;
        pointer-events: auto !important;
        color: #22d3ee !important;
    }

    /* Sidebar Navigation Enhancement (Enlarged & Professional) */
    section[data-testid="stSidebar"] {
        background-color: #0d1527 !important;
        border-right: 1px solid #1e293b !important;
    }
    section[data-testid="stSidebar"] div[data-testid="stRadio"] > div {
        gap: 0.5rem !important;
    }
    section[data-testid="stSidebar"] div[data-testid="stRadio"] label {
        font-size: 1.05rem !important;
        font-weight: 600 !important;
        color: #cbd5e1 !important;
        padding: 0.6rem 0.9rem !important;
        border-radius: 9px !important;
        background: #111a2e !important;
        border: 1px solid #1e293b !important;
        transition: all 0.2s cubic-bezier(0.4, 0, 0.2, 1) !important;
        cursor: pointer !important;
        display: flex !important;
        align-items: center !important;
        margin-bottom: 0.35rem !important;
    }
    section[data-testid="stSidebar"] div[data-testid="stRadio"] label:hover {
        background: rgba(34, 211, 238, 0.12) !important;
        color: #22d3ee !important;
        border-color: rgba(34, 211, 238, 0.4) !important;
        transform: translateX(3px) !important;
    }
    section[data-testid="stSidebar"] div[data-testid="stRadio"] label[data-checked="true"],
    section[data-testid="stSidebar"] div[data-testid="stRadio"] input:checked + div p {
        color: #22d3ee !important;
        font-weight: 700 !important;
    }

    /* Container padding */
    .block-container {
        padding-top: 1.75rem !important;
        padding-bottom: 3.5rem !important;
        max-width: 1200px;
    }

    /* Hero Section */
    .hero-container {
        background: linear-gradient(135deg, #111a2e 0%, #0f172a 100%);
        border: 1px solid #1e293b;
        border-radius: 14px;
        padding: 2.25rem 2rem;
        margin-bottom: 2rem;
        box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.3);
    }
    .hero-title {
        font-size: 2.3rem;
        font-weight: 800;
        color: #f8fafc;
        margin-bottom: 0.5rem;
    }
    .hero-title span {
        color: #22d3ee;
    }
    .hero-subtitle {
        font-size: 1.05rem;
        color: #94a3b8;
        line-height: 1.6;
        margin-bottom: 1rem;
    }
    .hero-badges {
        display: flex;
        gap: 0.5rem;
        flex-wrap: wrap;
    }
    .hero-badge {
        background-color: rgba(34, 211, 238, 0.1);
        border: 1px solid rgba(34, 211, 238, 0.3);
        color: #22d3ee;
        font-size: 0.78rem;
        font-weight: 600;
        padding: 4px 10px;
        border-radius: 20px;
    }

    /* Metric Cards */
    .metric-card {
        background-color: #111a2e;
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 1.35rem 1rem;
        text-align: center;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.25);
        transition: transform 0.2s ease, border-color 0.2s ease;
    }
    .metric-card:hover {
        transform: translateY(-3px);
        border-color: #22d3ee;
    }
    .metric-value {
        font-size: 2.1rem;
        font-family: 'Poppins', sans-serif;
        font-weight: 700;
        color: #22d3ee;
        margin-top: 0.35rem;
    }
    .metric-label {
        font-size: 0.8rem;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        font-weight: 600;
    }

    /* Feature Cards */
    .feature-card {
        background-color: #111a2e;
        border: 1px solid #1e293b;
        border-radius: 12px;
        padding: 1.5rem;
        height: 100%;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.2);
        transition: all 0.2s ease;
    }
    .feature-card:hover {
        border-color: #38bdf8;
        transform: translateY(-2px);
    }
    .feature-icon {
        font-size: 1.8rem;
        margin-bottom: 0.75rem;
        display: inline-block;
    }
    .feature-title {
        font-size: 1.1rem;
        font-weight: 700;
        color: #f8fafc;
        margin-bottom: 0.5rem;
    }
    .feature-desc {
        font-size: 0.88rem;
        color: #94a3b8;
        line-height: 1.55;
    }

    /* Large Verdict Badges */
    .badge-safe {
        background: linear-gradient(135deg, rgba(34, 197, 94, 0.2) 0%, rgba(34, 197, 94, 0.1) 100%);
        color: #4ade80;
        border: 1.5px solid #22c55e;
        padding: 10px 22px;
        border-radius: 30px;
        font-weight: 800;
        font-size: 1.2rem;
        display: inline-block;
        box-shadow: 0 0 15px rgba(34, 197, 94, 0.25);
    }
    .badge-suspicious {
        background: linear-gradient(135deg, rgba(245, 158, 11, 0.2) 0%, rgba(245, 158, 11, 0.1) 100%);
        color: #fbbf24;
        border: 1.5px solid #f59e0b;
        padding: 10px 22px;
        border-radius: 30px;
        font-weight: 800;
        font-size: 1.2rem;
        display: inline-block;
        box-shadow: 0 0 15px rgba(245, 158, 11, 0.25);
    }
    .badge-phishing {
        background: linear-gradient(135deg, rgba(239, 68, 68, 0.25) 0%, rgba(239, 68, 68, 0.1) 100%);
        color: #f87171;
        border: 1.5px solid #ef4444;
        padding: 10px 22px;
        border-radius: 30px;
        font-weight: 800;
        font-size: 1.2rem;
        display: inline-block;
        box-shadow: 0 0 15px rgba(239, 68, 68, 0.3);
    }

    /* Category highlights */
    .highlight-urgency { background-color: #831843; color: #fbcfe8; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
    .highlight-threat { background-color: #7f1d1d; color: #fecaca; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
    .highlight-credential_request { background-color: #581c87; color: #e9d5ff; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
    .highlight-financial_lure { background-color: #713f12; color: #fef08a; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
    .highlight-generic_greeting { background-color: #1e3a8a; color: #bfdbfe; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
    .highlight-impersonation { background-color: #14532d; color: #bbf7d0; padding: 2px 6px; border-radius: 4px; font-weight: 600; }
    .highlight-otp_kyc_payment { background-color: #7c2d12; color: #fed7aa; padding: 2px 6px; border-radius: 4px; font-weight: 600; }

    /* Legend pills */
    .legend-chip {
        display: inline-block;
        font-size: 0.78rem;
        padding: 3px 9px;
        border-radius: 6px;
        margin-right: 6px;
        margin-bottom: 6px;
        font-weight: 500;
    }

    /* Custom scrollbars */
    ::-webkit-scrollbar {
        width: 8px;
        height: 8px;
    }
    ::-webkit-scrollbar-track {
        background: #0b1220;
    }
    ::-webkit-scrollbar-thumb {
        background: #1e293b;
        border-radius: 4px;
    }
    ::-webkit-scrollbar-thumb:hover {
        background: #334155;
    }
    </style>
    """
    st.markdown(css, unsafe_allow_html=True)
