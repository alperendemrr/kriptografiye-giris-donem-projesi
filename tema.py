import time
from typing import Optional

import streamlit as st
import streamlit.components.v1 as components


def profesyonel_tema_uygula() -> None:
    """KMH-128 için üst düzey siber-lüks tasarım sistemi ve mikro etkileşim katmanı."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=Space+Grotesk:wght@600;700&display=swap');

        :root {
            --bg-void: #030712;
            --bg-panel: rgba(11, 17, 32, 0.76);
            --bg-panel-solid: rgba(13, 20, 38, 0.94);
            --bg-input: rgba(5, 10, 22, 0.90);
            --line-subtle: rgba(148, 163, 184, 0.14);
            --line-strong: rgba(56, 189, 248, 0.36);
            --cyan: #22D3EE;
            --sky: #38BDF8;
            --indigo: #818CF8;
            --emerald: #34D399;
            --amber: #FBBF24;
            --rose: #FB7185;
            --ink-1: #F8FAFC;
            --ink-2: #CBD5E1;
            --ink-3: #94A3B8;
            --r-xl: 18px;
            --r-lg: 14px;
            --r-md: 10px;
            --shadow-deep: 0 20px 44px -20px rgba(0, 0, 0, 0.92), inset 0 1px 0 rgba(255, 255, 255, 0.06);
            --shadow-neon: 0 0 0 1px rgba(56, 189, 248, 0.25), 0 14px 36px -14px rgba(34, 211, 238, 0.34);
        }

        /* ===== ANİMASYONLAR ===== */
        @keyframes kmhAurora {
            0%   { background-position: 0% 0%, 100% 0%, 50% 100%, 0 0; }
            50%  { background-position: 12% 8%, 88% 12%, 48% 92%, 0 0; }
            100% { background-position: 0% 0%, 100% 0%, 50% 100%, 0 0; }
        }

        @keyframes kmhFadeUp {
            from { opacity: 0; transform: translateY(8px); }
            to   { opacity: 1; transform: translateY(0); }
        }

        @keyframes kmhShimmer {
            0%   { transform: translateX(-140%) skewX(-18deg); }
            100% { transform: translateX(240%) skewX(-18deg); }
        }

        /* ===== GENEL ZEMİN VE TİPOGRAFİ ===== */
        html, body, [class*="css"], .stApp {
            font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
            color: var(--ink-1);
            -webkit-font-smoothing: antialiased;
            text-rendering: optimizeLegibility;
        }

        h1, h2, h3, .step-title {
            font-family: 'Space Grotesk', 'Plus Jakarta Sans', sans-serif !important;
            letter-spacing: -0.025em !important;
            color: #FFFFFF !important;
        }

        .mono, code, pre, [data-testid="stMetricValue"], .pro-table td {
            font-variant-numeric: tabular-nums !important;
        }

        .mono, code, pre {
            font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace !important;
        }

        .mono {
            background: linear-gradient(180deg, rgba(15, 23, 42, 0.94), rgba(8, 13, 27, 0.96)) !important;
            border: 1px solid rgba(56, 189, 248, 0.24) !important;
            color: #67E8F9 !important;
            padding: 2px 8px !important;
            border-radius: 7px !important;
            font-size: 0.83em !important;
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05) !important;
        }

        [data-testid="stAppViewContainer"] {
            background-color: var(--bg-void) !important;
            background-image:
                radial-gradient(920px circle at 8% -10%, rgba(34, 211, 238, 0.15), transparent 52%),
                radial-gradient(880px circle at 92% 0%, rgba(99, 102, 241, 0.16), transparent 50%),
                radial-gradient(760px circle at 50% 108%, rgba(16, 185, 129, 0.08), transparent 54%),
                radial-gradient(rgba(148, 163, 184, 0.14) 1px, transparent 1px) !important;
            background-size: 115% 115%, 115% 115%, 115% 115%, 26px 26px !important;
            background-attachment: fixed !important;
            animation: kmhAurora 22s ease-in-out infinite !important;
        }

        body:not(.kmh-fs-active) [data-testid="stHeader"] {
            background: rgba(3, 7, 18, 0.68) !important;
            backdrop-filter: blur(16px) saturate(150%) !important;
            -webkit-backdrop-filter: blur(16px) saturate(150%) !important;
            border-bottom: 1px solid rgba(148, 163, 184, 0.10) !important;
        }

        .block-container {
            padding-top: 2.3rem !important;
            padding-bottom: 3.4rem !important;
            max-width: 1400px !important;
        }
        [data-stale="true"],
        .stale-element {
            opacity: 1 !important;
            transition: none !important;
        }
 

        iframe[height="0"] {
            height: 0 !important;
            min-height: 0 !important;
            border: 0 !important;
            display: block !important;
        }
        [data-testid="stElementContainer"]:has(iframe[height="0"]) {
            margin: 0 !important;
            padding: 0 !important;
            height: 0 !important;
            overflow: hidden !important;
        }

        /* ===== KAYDIRMA ÇUBUĞU ===== */
        ::-webkit-scrollbar { width: 8px; height: 8px; }
        ::-webkit-scrollbar-track { background: #030712; }
        ::-webkit-scrollbar-thumb {
            background: linear-gradient(180deg, rgba(56, 189, 248, 0.45), rgba(99, 102, 241, 0.45));
            border-radius: 999px;
        }
        ::-webkit-scrollbar-thumb:hover {
            background: linear-gradient(180deg, rgba(34, 211, 238, 0.8), rgba(129, 140, 248, 0.8));
        }

        /* ===== YAN KONTROL PANELİ (SIDEBAR) ===== */
        [data-testid="stSidebar"] {
            background:
                radial-gradient(420px circle at 10% 0%, rgba(34, 211, 238, 0.10), transparent 60%),
                linear-gradient(180deg, rgba(7, 11, 24, 0.96) 0%, rgba(3, 7, 18, 0.99) 100%) !important;
            border-right: 1px solid rgba(56, 189, 248, 0.16) !important;
            box-shadow: 18px 0 48px -22px rgba(0, 0, 0, 0.95) !important;
        }

        [data-testid="stSidebar"] hr {
            border: 0 !important;
            height: 1px !important;
            background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.28), transparent) !important;
            margin: 0.95rem 0 !important;
        }

        /* ===== SPOTLIGHT IŞIK TAKİBİ ORTAK KATMANI ===== */
        .glass-card,
        [data-testid="stMetric"],
        .step-frame-header {
            position: relative !important;
            overflow: hidden !important;
        }

        .glass-card::before,
        [data-testid="stMetric"]::before,
        .step-frame-header::before {
            content: "";
            position: absolute;
            inset: 0;
            pointer-events: none;
            opacity: 0;
            background: radial-gradient(
                360px circle at var(--mx, 50%) var(--my, 50%),
                rgba(56, 189, 248, 0.13),
                transparent 62%
            );
            transition: opacity 0.25s ease;
            z-index: 0;
        }

        .glass-card:hover::before,
        [data-testid="stMetric"]:hover::before,
        .step-frame-header:hover::before {
            opacity: 1;
        }

        .glass-card > *,
        [data-testid="stMetric"] > *,
        .step-frame-header > * {
            position: relative;
            z-index: 1;
        }

        /* ===== BÖLÜM & ADIM ÇERÇEVE BAŞLIKLARI ===== */
        .step-frame-header {
            background:
                linear-gradient(120deg, var(--step-bg, rgba(34, 211, 238, 0.15)) 0%, rgba(11, 18, 35, 0.88) 46%, rgba(7, 12, 26, 0.94) 100%) !important;
            border: 1px solid var(--line-subtle) !important;
            border-left: 4px solid var(--step-color, var(--cyan)) !important;
            border-radius: var(--r-xl) !important;
            padding: 16px 22px !important;
            margin: 20px 0 16px 0 !important;
            display: flex !important;
            flex-wrap: wrap !important;
            align-items: center !important;
            justify-content: space-between !important;
            gap: 10px !important;
            box-shadow: var(--shadow-deep) !important;
            backdrop-filter: blur(16px) !important;
            -webkit-backdrop-filter: blur(16px) !important;
        }

        .step-frame-header::after {
            content: "";
            position: absolute;
            top: 0;
            left: 24px;
            right: 24px;
            height: 1px;
            background: linear-gradient(90deg, var(--step-color, var(--cyan)), rgba(255, 255, 255, 0.12), transparent);
            opacity: 0.7;
            pointer-events: none;
        }

        .step-badge {
            display: inline-flex !important;
            align-items: center !important;
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.7rem !important;
            font-weight: 700 !important;
            letter-spacing: 0.10em !important;
            text-transform: uppercase !important;
            padding: 4px 11px !important;
            border-radius: 999px !important;
            color: var(--step-color, var(--cyan)) !important;
            background: rgba(3, 7, 18, 0.72) !important;
            border: 1px solid var(--step-color, var(--cyan)) !important;
            box-shadow: 0 0 16px -4px var(--step-color, var(--cyan)) !important;
            margin-right: 12px !important;
        }

        .step-title {
            font-size: 1.14rem !important;
            font-weight: 700 !important;
        }

        .step-sub {
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.76rem !important;
            font-weight: 500 !important;
            color: var(--ink-3) !important;
            background: rgba(3, 7, 18, 0.45);
            border: 1px solid rgba(148, 163, 184, 0.12);
            padding: 4px 10px;
            border-radius: 999px;
        }

        /* ===== CAM KARTLAR VE FORMÜL KUTULARI ===== */
        .glass-card {
            background: linear-gradient(165deg, rgba(16, 25, 48, 0.80) 0%, rgba(8, 13, 27, 0.94) 100%) !important;
            border: 1px solid var(--line-subtle) !important;
            border-radius: var(--r-xl) !important;
            padding: 19px 22px !important;
            margin-bottom: 14px !important;
            box-shadow: var(--shadow-deep) !important;
            backdrop-filter: blur(18px) saturate(140%) !important;
            -webkit-backdrop-filter: blur(18px) saturate(140%) !important;
            transition: transform 0.22s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.22s ease, box-shadow 0.22s ease !important;
        }

        .glass-card:hover {
            transform: translateY(-2.5px);
            border-color: rgba(56, 189, 248, 0.38) !important;
            box-shadow: var(--shadow-deep), var(--shadow-neon) !important;
        }

        .formula-callout {
            background:
                radial-gradient(500px circle at 0% 50%, rgba(34, 211, 238, 0.10), transparent 65%),
                linear-gradient(135deg, rgba(12, 21, 42, 0.92), rgba(7, 12, 26, 0.94)) !important;
            border: 1px solid rgba(56, 189, 248, 0.26) !important;
            border-left: 3.5px solid var(--cyan) !important;
            border-radius: var(--r-lg) !important;
            padding: 15px 19px !important;
            margin: 12px 0 !important;
            box-shadow: var(--shadow-deep) !important;
        }

        /* ===== KPI METRİK KUTULARI ===== */
        [data-testid="stMetric"] {
            background: linear-gradient(165deg, rgba(15, 24, 46, 0.88) 0%, rgba(8, 13, 26, 0.96) 100%) !important;
            border: 1px solid var(--line-subtle) !important;
            border-top: 2px solid rgba(56, 189, 248, 0.45) !important;
            border-radius: var(--r-lg) !important;
            padding: 15px 18px !important;
            box-shadow: var(--shadow-deep) !important;
            transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.2s ease, box-shadow 0.2s ease !important;
        }

        [data-testid="stMetric"]:hover {
            transform: translateY(-2.5px);
            border-color: rgba(56, 189, 248, 0.45) !important;
            border-top-color: var(--cyan) !important;
            box-shadow: var(--shadow-deep), var(--shadow-neon) !important;
        }

        [data-testid="stMetricLabel"] {
            font-size: 0.72rem !important;
            font-weight: 700 !important;
            color: var(--ink-3) !important;
            text-transform: uppercase !important;
            letter-spacing: 0.07em !important;
        }

        [data-testid="stMetricValue"] {
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 1.52rem !important;
            font-weight: 700 !important;
            color: #FFFFFF !important;
            text-shadow: 0 0 24px rgba(56, 189, 248, 0.26) !important;
        }

        [data-testid="stMetricDelta"] {
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.75rem !important;
            font-weight: 600 !important;
            margin-top: 3px !important;
        }

        /* ===== BUTONLAR ===== */
        .stButton > button,
        .stDownloadButton > button {
            position: relative !important;
            overflow: hidden !important;
            border-radius: 12px !important;
            font-family: 'Plus Jakarta Sans', sans-serif !important;
            font-weight: 700 !important;
            font-size: 0.87rem !important;
            letter-spacing: 0.015em !important;
            padding: 0.62rem 1.15rem !important;
            transition: transform 0.16s cubic-bezier(0.22, 1, 0.36, 1), box-shadow 0.2s ease, border-color 0.2s ease, filter 0.2s ease !important;
        }

        .stButton > button:active,
        .stDownloadButton > button:active {
            transform: scale(0.982) !important;
        }

        .stButton > button[kind="primary"],
        .stButton > button[data-testid="stBaseButton-primary"] {
            background: linear-gradient(135deg, #0891B2 0%, #2563EB 50%, #4F46E5 100%) !important;
            border: 1px solid rgba(103, 232, 249, 0.55) !important;
            color: #FFFFFF !important;
            box-shadow:
                0 10px 28px -8px rgba(37, 99, 235, 0.75),
                0 0 20px -6px rgba(34, 211, 238, 0.45),
                inset 0 1px 0 rgba(255, 255, 255, 0.28) !important;
        }

        .stButton > button[kind="primary"]::after,
        .stButton > button[data-testid="stBaseButton-primary"]::after {
            content: "";
            position: absolute;
            top: 0;
            left: 0;
            width: 45%;
            height: 100%;
            background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.26), transparent);
            transform: translateX(-140%) skewX(-18deg);
            pointer-events: none;
        }

        .stButton > button[kind="primary"]:hover,
        .stButton > button[data-testid="stBaseButton-primary"]:hover {
            transform: translateY(-2px) !important;
            filter: brightness(1.10) !important;
            border-color: rgba(165, 243, 252, 0.85) !important;
            box-shadow:
                0 16px 34px -8px rgba(34, 211, 238, 0.60),
                0 0 28px -4px rgba(79, 70, 229, 0.55),
                inset 0 1px 0 rgba(255, 255, 255, 0.36) !important;
        }

        .stButton > button[kind="primary"]:hover::after,
        .stButton > button[data-testid="stBaseButton-primary"]:hover::after {
            animation: kmhShimmer 0.75s ease forwards;
        }

        .stButton > button[kind="secondary"],
        .stButton > button[data-testid="stBaseButton-secondary"],
        .stDownloadButton > button {
            background: linear-gradient(180deg, rgba(19, 29, 54, 0.86) 0%, rgba(11, 18, 35, 0.94) 100%) !important;
            border: 1px solid rgba(148, 163, 184, 0.24) !important;
            color: #E2E8F0 !important;
            box-shadow: 0 4px 14px -6px rgba(0, 0, 0, 0.75), inset 0 1px 0 rgba(255, 255, 255, 0.06) !important;
        }

        .stButton > button[kind="secondary"]:hover,
        .stButton > button[data-testid="stBaseButton-secondary"]:hover,
        .stDownloadButton > button:hover {
            background: linear-gradient(180deg, rgba(26, 41, 74, 0.95) 0%, rgba(15, 23, 42, 0.98) 100%) !important;
            border-color: rgba(56, 189, 248, 0.62) !important;
            color: #67E8F9 !important;
            transform: translateY(-1.5px) !important;
            box-shadow: 0 10px 22px -10px rgba(34, 211, 238, 0.42) !important;
        }

        /* ===== RADYO SEÇİCİLERİ ===== */
        [data-testid="stRadio"] [role="radiogroup"] {
            gap: 6px !important;
        }

        [data-testid="stRadio"] [role="radiogroup"] label {
            background: rgba(11, 18, 35, 0.76) !important;
            border: 1px solid rgba(148, 163, 184, 0.16) !important;
            border-radius: 10px !important;
            padding: 7px 12px !important;
            margin: 0 !important;
            transition: all 0.18s ease !important;
            cursor: pointer !important;
        }

        [data-testid="stRadio"] [role="radiogroup"] label:hover {
            border-color: rgba(56, 189, 248, 0.42) !important;
            background: rgba(19, 31, 58, 0.86) !important;
        }

        [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {
            background: linear-gradient(135deg, rgba(6, 182, 212, 0.22), rgba(79, 70, 229, 0.24)) !important;
            border-color: rgba(34, 211, 238, 0.68) !important;
            box-shadow: 0 0 18px -6px rgba(34, 211, 238, 0.48) !important;
        }

        /* ===== KAYDIRICI (SLIDER) ===== */
        [data-testid="stSlider"] [role="slider"] {
            background: #22D3EE !important;
            border: 2px solid #FFFFFF !important;
            box-shadow: 0 0 14px rgba(34, 211, 238, 0.85) !important;
        }

        /* ===== METİN GİRİŞLERİ ===== */
        .stTextInput input,
        .stTextArea textarea,
        .stNumberInput input,
        [data-baseweb="select"] > div {
            background: var(--bg-input) !important;
            border: 1px solid rgba(148, 163, 184, 0.20) !important;
            border-radius: 11px !important;
            color: #F8FAFC !important;
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.87rem !important;
            box-shadow: inset 0 2px 6px rgba(0, 0, 0, 0.45) !important;
            transition: border-color 0.18s ease, box-shadow 0.18s ease, background 0.18s ease !important;
        }

        .stTextInput input:focus,
        .stTextArea textarea:focus,
        .stNumberInput input:focus,
        [data-baseweb="select"] > div:focus-within {
            background: rgba(7, 14, 30, 0.98) !important;
            border-color: var(--cyan) !important;
            box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.18), 0 0 20px -4px rgba(34, 211, 238, 0.35) !important;
            outline: none !important;
        }

        /* ===== 4x4 HİLL MATRİSİ KÖŞELİ PARANTEZ ÇERÇEVESİ ===== */
        [data-testid="stVerticalBlock"]:has(.mat-bracket-marker) {
            position: relative !important;
            padding: 10px 14px !important;
            margin: 6px 0 10px 0 !important;
            border-radius: 14px !important;
            background: rgba(6, 11, 24, 0.72) !important;
            border-left: 3px solid var(--cyan) !important;
            border-right: 3px solid var(--cyan) !important;
            border-top: 1px solid rgba(56, 189, 248, 0.18) !important;
            border-bottom: 1px solid rgba(56, 189, 248, 0.18) !important;
            box-shadow: inset 0 0 24px -12px rgba(34, 211, 238, 0.25) !important;
        }

        [data-testid="stVerticalBlock"]:has(.mat-bracket-marker) .stTextInput input {
            text-align: center !important;
            font-weight: 700 !important;
            padding: 0.38rem 0.2rem !important;
            color: #67E8F9 !important;
            background: rgba(11, 19, 38, 0.92) !important;
            border-color: rgba(56, 189, 248, 0.22) !important;
        }

        /* ===== TABLOLAR (PRO TABLE) ===== */
        .pro-table-wrap {
            overflow-x: auto !important;
            border-radius: var(--r-lg) !important;
            border: 1px solid var(--line-subtle) !important;
            background: rgba(8, 13, 26, 0.90) !important;
            box-shadow: var(--shadow-deep) !important;
            margin: 10px 0 16px 0 !important;
        }

        .pro-table {
            width: 100% !important;
            border-collapse: collapse !important;
            font-size: 0.85rem !important;
        }

        .pro-table thead tr {
            background: linear-gradient(90deg, rgba(23, 37, 68, 0.86), rgba(15, 23, 42, 0.95)) !important;
            border-bottom: 1px solid rgba(56, 189, 248, 0.30) !important;
        }

        .pro-table th {
            padding: 12px 15px !important;
            text-align: left !important;
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.72rem !important;
            font-weight: 700 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.08em !important;
            color: #93C5FD !important;
        }

        .pro-table td {
            padding: 11px 15px !important;
            border-bottom: 1px solid rgba(148, 163, 184, 0.08) !important;
            color: #E2E8F0 !important;
            vertical-align: middle !important;
            transition: background 0.14s ease !important;
        }

        .pro-table tbody tr:last-child td { border-bottom: none !important; }
        .pro-table tbody tr:hover td { background: rgba(56, 189, 248, 0.07) !important; }

        /* ===== DURUM ROZETLERİ (PILLS) ===== */
        .pill {
            display: inline-flex !important;
            align-items: center !important;
            gap: 5px !important;
            padding: 4px 11px !important;
            border-radius: 999px !important;
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.74rem !important;
            font-weight: 700 !important;
            white-space: nowrap !important;
        }

        .pill-emerald {
            background: rgba(16, 185, 129, 0.16) !important;
            color: #6EE7B7 !important;
            border: 1px solid rgba(52, 211, 153, 0.48) !important;
            box-shadow: 0 0 14px -5px rgba(16, 185, 129, 0.55) !important;
        }

        .pill-rose {
            background: rgba(244, 63, 94, 0.16) !important;
            color: #FDA4AF !important;
            border: 1px solid rgba(251, 113, 133, 0.52) !important;
            box-shadow: 0 0 14px -5px rgba(244, 63, 94, 0.55) !important;
        }

        .pill-amber {
            background: rgba(245, 158, 11, 0.16) !important;
            color: #FDE68A !important;
            border: 1px solid rgba(251, 191, 36, 0.50) !important;
        }

        .pill-cyan {
            background: rgba(6, 182, 212, 0.16) !important;
            color: #67E8F9 !important;
            border: 1px solid rgba(34, 211, 238, 0.50) !important;
            box-shadow: 0 0 14px -5px rgba(34, 211, 238, 0.55) !important;
        }

        /* ===== SEKMELER, EXPANDER, KOD VE GRAFİK ÇERÇEVELERİ ===== */
        .stTabs [data-baseweb="tab-list"] {
            gap: 6px !important;
            background: rgba(8, 13, 26, 0.85) !important;
            padding: 6px !important;
            border-radius: 14px !important;
            border: 1px solid var(--line-subtle) !important;
            box-shadow: inset 0 2px 8px rgba(0, 0, 0, 0.45) !important;
        }

        .stTabs [data-baseweb="tab"] {
            border-radius: 10px !important;
            padding: 9px 18px !important;
            font-weight: 700 !important;
            color: var(--ink-3) !important;
            transition: all 0.18s ease !important;
        }

        .stTabs [data-baseweb="tab"]:hover {
            color: #FFFFFF !important;
            background: rgba(30, 41, 59, 0.55) !important;
        }

        .stTabs [aria-selected="true"] {
            background: linear-gradient(135deg, rgba(6, 182, 212, 0.25), rgba(79, 70, 229, 0.28)) !important;
            color: #FFFFFF !important;
            border: 1px solid rgba(56, 189, 248, 0.48) !important;
            box-shadow: 0 6px 18px -8px rgba(34, 211, 238, 0.55) !important;
        }

        [data-testid="stExpander"] {
            background: rgba(9, 15, 30, 0.84) !important;
            border: 1px solid var(--line-subtle) !important;
            border-radius: var(--r-lg) !important;
            box-shadow: var(--shadow-deep) !important;
            overflow: hidden !important;
        }

        [data-testid="stPyplot"] {
            background: linear-gradient(180deg, rgba(10, 18, 34, 0.96), rgba(6, 11, 24, 0.98)) !important;
            border: 1px solid rgba(56, 189, 248, 0.22) !important;
            border-radius: var(--r-xl) !important;
            padding: 12px !important;
            margin: 12px 0 16px 0 !important;
            box-shadow: var(--shadow-deep) !important;
        }

        [data-testid="stCodeBlock"] {
            border-radius: var(--r-md) !important;
            border: 1px solid rgba(56, 189, 248, 0.20) !important;
            overflow: hidden !important;
        }

        [data-testid="stAlert"] {
            border-radius: var(--r-lg) !important;
            backdrop-filter: blur(12px) !important;
        }

        /* ===== MOBİL UYUMLULUK ===== */
        @media (max-width: 768px) {
            .block-container {
                padding-left: 0.85rem !important;
                padding-right: 0.85rem !important;
                padding-top: 1.7rem !important;
            }
            .step-frame-header { padding: 13px 15px !important; }
            .step-title { font-size: 0.98rem !important; }
            [data-testid="stMetricValue"] { font-size: 1.24rem !important; }
            .glass-card { padding: 15px !important; }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    components.html(
        r"""
        <script>
        (function () {
            const pWin = window.parent;
            const pDoc = pWin.document;
            if (!pDoc || !pDoc.body) return;

            let bar = pDoc.getElementById('kmh-scroll-bar');
            if (!bar) {
                bar = pDoc.createElement('div');
                bar.id = 'kmh-scroll-bar';
                bar.style.cssText =
                    'position:fixed;top:0;left:0;height:2.5px;width:0%;z-index:999995;' +
                    'pointer-events:none;' +
                    'background:linear-gradient(90deg,#22D3EE,#38BDF8,#818CF8,#34D399);' +
                    'box-shadow:0 0 12px rgba(34,211,238,0.85);' +
                    'transition:width 0.08s linear;';
                pDoc.body.appendChild(bar);
            }

            if (!pWin.__kmhProFxBound) {
                pWin.__kmhProFxBound = true;

                const TARGET_SEL = '.glass-card, [data-testid="stMetric"], .step-frame-header';
                pDoc.addEventListener('pointermove', function (e) {
                    const el = e.target && e.target.closest ? e.target.closest(TARGET_SEL) : null;
                    if (!el) return;
                    const rect = el.getBoundingClientRect();
                    el.style.setProperty('--mx', (e.clientX - rect.left) + 'px');
                    el.style.setProperty('--my', (e.clientY - rect.top) + 'px');
                }, { passive: true });

                function updateScrollBar() {
                    const scroller =
                        pDoc.querySelector('[data-testid="stAppViewContainer"]') ||
                        pDoc.querySelector('[data-testid="stMain"]') ||
                        pDoc.querySelector('section.main') ||
                        pDoc.documentElement;
                    if (!scroller) return;
                    const maxScroll = Math.max(scroller.scrollHeight - scroller.clientHeight, 1);
                    const pct = Math.min(100, Math.max(0, (scroller.scrollTop / maxScroll) * 100));
                    const b = pDoc.getElementById('kmh-scroll-bar');
                    if (b) b.style.width = pct.toFixed(1) + '%';
                }

                pDoc.addEventListener('scroll', updateScrollBar, true);
                pWin.addEventListener('resize', updateScrollBar, { passive: true });
                updateScrollBar();
            }

            /* Yalnızca alttaki Önceki/Sonraki Aşama butonlarını işaretle */
            if (!pWin.__kmhAltAsamaFlagBound) {
                pWin.__kmhAltAsamaFlagBound = true;
                pDoc.addEventListener('click', function (e) {
                    const btn = e.target && e.target.closest ? e.target.closest('button') : null;
                    if (!btn) return;
                    const txt = (btn.innerText || btn.textContent || '')
                        .toLocaleLowerCase('tr-TR')
                        .replace(/\s+/g, ' ')
                        .trim();

                    const altAsamaButonu =
                        txt.includes('önceki aşama') ||
                        txt.includes('sonraki aşama') ||
                        txt.includes('önceki adım') ||
                        txt.includes('sonraki adım');

                    pWin.__kmhScrollNext = altAsamaButonu ? Date.now() : 0;
                }, true);
            }
        })();
        </script>
        """,
        height=0,
    )

    # Aşama değiştiğinde, YALNIZCA alttaki Önceki/Sonraki Aşama butonuna basıldıysa en başa kaydır
    asama_durum = tuple(
        (k, st.session_state[k])
        for k in sorted(k for k in st.session_state.keys() if isinstance(k, str))
        if type(st.session_state[k]) is int
        and any(w in k.lower() for w in ("asama", "step", "stage", "adim"))
        and not k.startswith("_kmh_")
    )
    eski_asama = st.session_state.get("_kmh_son_asama")
    st.session_state["_kmh_son_asama"] = asama_durum

    if eski_asama is not None and asama_durum != eski_asama:
        scroll_js = r"""
        <script>
        (function () {
            /* __NONCE__ */
            const pWin = window.parent;
            const pDoc = pWin.document;
            if (!pDoc || !pDoc.body) return;

            const ts = pWin.__kmhScrollNext || 0;
            if (!ts || (Date.now() - ts) > 4000) return;
            pWin.__kmhScrollNext = 0;

            let iptal = false;
            const durdur = function () { iptal = true; };
            pDoc.addEventListener('wheel', durdur, { passive: true, once: true });
            pDoc.addEventListener('touchstart', durdur, { passive: true, once: true });

            function basaKaydir() {
                if (iptal) return;
                try {
                    if (pDoc.activeElement && typeof pDoc.activeElement.blur === 'function') {
                        pDoc.activeElement.blur();
                    }
                } catch (e) {}

                const ustHedef =
                    pDoc.querySelector('.kmh-hero') ||
                    pDoc.querySelector('[data-testid="stMainBlockContainer"]') ||
                    pDoc.querySelector('.block-container');
                if (ustHedef && typeof ustHedef.scrollIntoView === 'function') {
                    try { ustHedef.scrollIntoView({ behavior: 'instant', block: 'start' }); }
                    catch (e) { ustHedef.scrollIntoView(true); }
                }

                const tumu = pDoc.querySelectorAll('div, section, main');
                for (let i = 0; i < tumu.length; i++) {
                    const el = tumu[i];
                    if (el.scrollTop > 0 && !el.closest('[data-testid="stSidebar"]')) {
                        el.style.overflowAnchor = 'none';
                        el.scrollTop = 0;
                    }
                }

                pDoc.documentElement.scrollTop = 0;
                pDoc.body.scrollTop = 0;
                try { pWin.scrollTo({ top: 0, behavior: 'instant' }); } catch (e) { pWin.scrollTo(0, 0); }

                const bar = pDoc.getElementById('kmh-scroll-bar');
                if (bar) bar.style.width = '0%';
            }

            basaKaydir();
            pWin.requestAnimationFrame(basaKaydir);
            setTimeout(basaKaydir, 90);
            setTimeout(basaKaydir, 240);
        })();
        </script>
        """.replace("__NONCE__", str(time.time_ns()))
        components.html(scroll_js, height=0)


def ust_hero_ciz(
    tur_sayisi: Optional[int] = None,
    mds_aktif: Optional[bool] = None,
) -> None:
    """Ana sayfa üstüne canlı telemetri ve mimari akış şeritli Hero paneli çizer."""
    tur_metin = f"R = {tur_sayisi} Tur" if tur_sayisi is not None else "R = 10 Tur"
    if mds_aktif is True:
        mds_metin = "4×4 MDS ✓"
        mds_renk = "#6EE7B7"
    elif mds_aktif is False:
        mds_metin = "MDS Değil !"
        mds_renk = "#FDE68A"
    else:
        mds_metin = "GF(2⁸) MDS"
        mds_renk = "#67E8F9"

    hero_html = f"""
    <style>
    @keyframes kmhHeroPulse {{
        0%, 100% {{ box-shadow: 0 0 0 0 rgba(52, 211, 153, 0.70); }}
        50%      {{ box-shadow: 0 0 0 6px rgba(52, 211, 153, 0.0); }}
    }}
    @keyframes kmhGradShift {{
        0%   {{ background-position: 0% 50%; }}
        50%  {{ background-position: 100% 50%; }}
        100% {{ background-position: 0% 50%; }}
    }}
    .kmh-hero {{
        position: relative;
        overflow: hidden;
        border-radius: 22px;
        padding: 24px 28px 18px 28px;
        margin: 4px 0 20px 0;
        background:
            radial-gradient(640px circle at 6% 0%, rgba(34, 211, 238, 0.20), transparent 55%),
            radial-gradient(560px circle at 96% 12%, rgba(99, 102, 241, 0.22), transparent 52%),
            linear-gradient(155deg, rgba(13, 22, 43, 0.92) 0%, rgba(7, 12, 26, 0.96) 100%);
        border: 1px solid rgba(56, 189, 248, 0.28);
        box-shadow:
            0 24px 54px -22px rgba(0, 0, 0, 0.92),
            0 0 40px -18px rgba(34, 211, 238, 0.35),
            inset 0 1px 0 rgba(255, 255, 255, 0.10);
        backdrop-filter: blur(20px);
        -webkit-backdrop-filter: blur(20px);
    }}
    .kmh-hero::before {{
        content: "";
        position: absolute;
        top: 0;
        left: 28px;
        right: 28px;
        height: 1.5px;
        background: linear-gradient(90deg, transparent, #22D3EE 25%, #818CF8 75%, transparent);
        opacity: 0.85;
    }}
    .kmh-hero-grid {{
        display: grid;
        grid-template-columns: minmax(0, 1.45fr) minmax(260px, 0.95fr);
        gap: 22px;
        align-items: center;
    }}
    .kmh-hero-eyebrow {{
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px;
        margin-bottom: 12px;
    }}
    .kmh-live-pill {{
        display: inline-flex;
        align-items: center;
        gap: 7px;
        padding: 4px 11px;
        border-radius: 999px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.71rem;
        font-weight: 700;
        letter-spacing: 0.06em;
        color: #6EE7B7;
        background: rgba(16, 185, 129, 0.14);
        border: 1px solid rgba(52, 211, 153, 0.42);
    }}
    .kmh-live-dot {{
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #34D399;
        animation: kmhHeroPulse 2s infinite;
    }}
    .kmh-course-pill {{
        display: inline-flex;
        align-items: center;
        padding: 4px 11px;
        border-radius: 999px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.71rem;
        font-weight: 600;
        letter-spacing: 0.05em;
        color: #CBD5E1;
        background: rgba(15, 23, 42, 0.72);
        border: 1px solid rgba(148, 163, 184, 0.24);
    }}
    .kmh-hero-title {{
        margin: 0 0 8px 0;
        font-family: 'Space Grotesk', 'Plus Jakarta Sans', sans-serif;
        font-size: clamp(1.85rem, 3.2vw, 2.55rem);
        font-weight: 800;
        line-height: 1.08;
        letter-spacing: -0.03em;
        color: #FFFFFF;
    }}
    .kmh-hero-brand {{
        background: linear-gradient(90deg, #67E8F9 0%, #38BDF8 35%, #A5B4FC 70%, #6EE7B7 100%);
        background-size: 220% 220%;
        -webkit-background-clip: text;
        background-clip: text;
        color: transparent;
        animation: kmhGradShift 8s ease infinite;
    }}
    .kmh-hero-desc {{
        margin: 0;
        font-size: 0.93rem;
        line-height: 1.55;
        color: #CBD5E1;
        max-width: 640px;
    }}
    .kmh-telemetry {{
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 10px;
    }}
    .kmh-tele-box {{
        background: rgba(5, 10, 22, 0.72);
        border: 1px solid rgba(148, 163, 184, 0.18);
        border-radius: 13px;
        padding: 11px 13px;
        box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05);
        transition: border-color 0.2s ease, transform 0.2s ease;
    }}
    .kmh-tele-box:hover {{
        border-color: rgba(56, 189, 248, 0.48);
        transform: translateY(-1.5px);
    }}
    .kmh-tele-lbl {{
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.67rem;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #94A3B8;
        margin-bottom: 3px;
    }}
    .kmh-tele-val {{
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.98rem;
        font-weight: 700;
        color: #F8FAFC;
    }}
    .kmh-pipe-strip {{
        margin-top: 18px;
        padding-top: 13px;
        border-top: 1px solid rgba(148, 163, 184, 0.14);
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 7px;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.73rem;
        color: #94A3B8;
    }}
    .kmh-pipe-node {{
        padding: 3px 9px;
        border-radius: 7px;
        background: rgba(15, 23, 42, 0.84);
        border: 1px solid rgba(56, 189, 248, 0.22);
        color: #E2E8F0;
        font-weight: 600;
    }}
    .kmh-pipe-arr {{
        color: #38BDF8;
        font-weight: 700;
    }}
    @media (max-width: 860px) {{
        .kmh-hero {{
            padding: 18px 16px 14px 16px;
            border-radius: 16px;
        }}
        .kmh-hero-grid {{
            grid-template-columns: 1fr;
            gap: 14px;
        }}
        .kmh-pipe-strip {{
            font-size: 0.68rem;
            gap: 5px;
        }}
    }}
    </style>
    <div class="kmh-hero glass-card">
      <div class="kmh-hero-grid">
        <div>
          <div class="kmh-hero-eyebrow">
            <span class="kmh-live-pill"><span class="kmh-live-dot"></span>SİSTEM AKTİF · 128-BİT SPN</span>
            <span class="kmh-course-pill">AKDENİZ ÜNİVERSİTESİ · MAT 469 KRİPTOGRAFİYE GİRİŞ</span>
          </div>
          <h1 class="kmh-hero-title">
            <span class="kmh-hero-brand">KMH-128</span> Hibrit Şifreleme &amp; Kriptoanaliz Stüdyosu
          </h1>
          <p class="kmh-hero-desc">
            Klasik Hill matris cebrini sonlu cisim <b>GF(2⁸)</b>, doğrusal olmayan <b>AES S-Kutusu</b>,
            filtreli <b>128-bit LFSR</b> anahtar çizelgesi ve <b>CBC + HMAC-SHA256</b> korumasıyla birleştiren
            interaktif blok şifreleme ve canlı kriptoanaliz laboratuvarı.
          </p>
        </div>
        <div class="kmh-telemetry">
          <div class="kmh-tele-box">
            <div class="kmh-tele-lbl">Blok &amp; Anahtar</div>
            <div class="kmh-tele-val" style="color:#67E8F9;">128-Bit · 2¹²⁸</div>
          </div>
          <div class="kmh-tele-box">
            <div class="kmh-tele-lbl">Aktif Tur Sayısı</div>
            <div class="kmh-tele-val" style="color:#A5B4FC;">{tur_metin}</div>
          </div>
          <div class="kmh-tele-box">
            <div class="kmh-tele-lbl">Yayılma Katmanı</div>
            <div class="kmh-tele-val" style="color:{mds_renk};">{mds_metin}</div>
          </div>
          <div class="kmh-tele-box">
            <div class="kmh-tele-lbl">Çalışma Kipi</div>
            <div class="kmh-tele-val" style="color:#6EE7B7;">CBC + HMAC</div>
          </div>
        </div>
      </div>
      <div class="kmh-pipe-strip">
        <span style="color:#67E8F9;font-weight:700;margin-right:4px;">MİMARİ:</span>
        <span class="kmh-pipe-node">UTF-8 + PKCS#7</span>
        <span class="kmh-pipe-arr">→</span>
        <span class="kmh-pipe-node">CBC ⊕ IV</span>
        <span class="kmh-pipe-arr">→</span>
        <span class="kmh-pipe-node">AES S-Kutusu</span>
        <span class="kmh-pipe-arr">→</span>
        <span class="kmh-pipe-node">GF(2⁸) Hill × Transpoz</span>
        <span class="kmh-pipe-arr">→</span>
        <span class="kmh-pipe-node">Filtreli LFSR ⊕ Kᵣ</span>
        <span class="kmh-pipe-arr">→</span>
        <span class="kmh-pipe-node">HMAC-SHA256</span>
      </div>
    </div>
    """
    cleaned = "\n".join(line.strip() for line in hero_html.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)
