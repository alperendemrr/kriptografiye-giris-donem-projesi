import streamlit as st


def profesyonel_tema_uygula() -> None:
    """KMH-128 için modern, yüksek kontrastlı ve responsive tasarım sistemini yükler."""
    st.markdown(
        """
        <style>
        @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap');

        :root {
            --bg-deep: #050814;
            --bg-surface: rgba(13, 21, 38, 0.78);
            --bg-surface-strong: rgba(15, 23, 42, 0.92);
            --bg-elevated: rgba(20, 31, 56, 0.85);
            --border-subtle: rgba(148, 163, 184, 0.16);
            --border-glow: rgba(56, 189, 248, 0.45);
            --accent-cyan: #22D3EE;
            --accent-blue: #38BDF8;
            --accent-indigo: #818CF8;
            --accent-emerald: #34D399;
            --accent-rose: #FB7185;
            --accent-amber: #FBBF24;
            --text-primary: #F8FAFC;
            --text-secondary: #CBD5E1;
            --text-muted: #94A3B8;
            --radius-lg: 16px;
            --radius-md: 12px;
            --radius-sm: 9px;
            --shadow-card: 0 12px 32px -12px rgba(2, 6, 23, 0.78), inset 0 1px 0 rgba(255, 255, 255, 0.05);
            --shadow-glow: 0 0 28px -8px rgba(34, 211, 238, 0.28);
        }

        /* ===== GENEL ZEMİN VE TİPOGRAFİ ===== */
        html, body, [class*="css"], .stApp {
            font-family: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, sans-serif !important;
            color: var(--text-primary);
            -webkit-font-smoothing: antialiased;
        }

        [data-testid="stAppViewContainer"] {
            background-color: var(--bg-deep) !important;
            background-image:
                radial-gradient(900px circle at 12% -6%, rgba(34, 211, 238, 0.12), transparent 52%),
                radial-gradient(850px circle at 88% 4%, rgba(99, 102, 241, 0.13), transparent 50%),
                radial-gradient(700px circle at 50% 100%, rgba(16, 185, 129, 0.07), transparent 55%),
                linear-gradient(rgba(148, 163, 184, 0.032) 1px, transparent 1px),
                linear-gradient(90deg, rgba(148, 163, 184, 0.032) 1px, transparent 1px) !important;
            background-size: 100% 100%, 100% 100%, 100% 100%, 42px 42px, 42px 42px !important;
            background-attachment: fixed !important;
        }

        [data-testid="stHeader"] {
            background: rgba(5, 8, 20, 0.62) !important;
            backdrop-filter: blur(12px) !important;
            -webkit-backdrop-filter: blur(12px) !important;
            border-bottom: 1px solid rgba(148, 163, 184, 0.08) !important;
        }

        .block-container {
            padding-top: 2.2rem !important;
            padding-bottom: 3rem !important;
            max-width: 1380px !important;
        }

        /* ===== ÖZEL KAYDIRMA ÇUBUĞU ===== */
        ::-webkit-scrollbar {
            width: 8px;
            height: 8px;
        }
        ::-webkit-scrollbar-track {
            background: rgba(5, 8, 20, 0.9);
        }
        ::-webkit-scrollbar-thumb {
            background: rgba(71, 85, 105, 0.65);
            border-radius: 999px;
        }
        ::-webkit-scrollbar-thumb:hover {
            background: rgba(56, 189, 248, 0.65);
        }

        /* ===== YAN KONTROL PANELİ (SIDEBAR) ===== */
        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, rgba(9, 14, 28, 0.96) 0%, rgba(6, 10, 22, 0.98) 100%) !important;
            border-right: 1px solid var(--border-subtle) !important;
            box-shadow: 12px 0 36px -18px rgba(0, 0, 0, 0.85) !important;
        }

        [data-testid="stSidebar"] hr {
            border-color: rgba(148, 163, 184, 0.14) !important;
            margin: 0.85rem 0 !important;
        }

        /* ===== BAŞLIKLAR VE MONOSPACE KOD ===== */
        h1, h2, h3, h4, h5 {
            letter-spacing: -0.02em !important;
            color: var(--text-primary) !important;
        }

        .mono, code, pre {
            font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, monospace !important;
        }

        .mono {
            background: rgba(15, 23, 42, 0.88) !important;
            border: 1px solid rgba(56, 189, 248, 0.22) !important;
            color: #67E8F9 !important;
            padding: 2px 7px !important;
            border-radius: 6px !important;
            font-size: 0.84em !important;
        }

        /* ===== ADIM / BÖLÜM ÇERÇEVE BAŞLIKLARI ===== */
        .step-frame-header {
            background: linear-gradient(
                135deg,
                var(--step-bg, rgba(34, 211, 238, 0.14)) 0%,
                rgba(13, 21, 38, 0.86) 58%,
                rgba(10, 16, 30, 0.92) 100%
            ) !important;
            border: 1px solid var(--border-subtle) !important;
            border-left: 4px solid var(--step-color, var(--accent-cyan)) !important;
            border-radius: var(--radius-lg) !important;
            padding: 15px 20px !important;
            margin: 18px 0 16px 0 !important;
            display: flex !important;
            flex-wrap: wrap !important;
            align-items: center !important;
            justify-content: space-between !important;
            gap: 10px !important;
            box-shadow: var(--shadow-card) !important;
            backdrop-filter: blur(12px) !important;
            -webkit-backdrop-filter: blur(12px) !important;
        }

        .step-badge {
            display: inline-flex !important;
            align-items: center !important;
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.72rem !important;
            font-weight: 700 !important;
            letter-spacing: 0.08em !important;
            text-transform: uppercase !important;
            padding: 4px 10px !important;
            border-radius: 999px !important;
            color: var(--step-color, var(--accent-cyan)) !important;
            background: rgba(2, 6, 23, 0.58) !important;
            border: 1px solid var(--step-color, var(--accent-cyan)) !important;
            margin-right: 10px !important;
        }

        .step-title {
            font-size: 1.08rem !important;
            font-weight: 800 !important;
            color: #FFFFFF !important;
            letter-spacing: -0.015em !important;
        }

        .step-sub {
            font-size: 0.8rem !important;
            font-weight: 500 !important;
            color: var(--text-muted) !important;
        }

        /* ===== CAM KARTLAR (GLASS CARDS) VE FORMÜL KUTULARI ===== */
        .glass-card {
            background: linear-gradient(160deg, rgba(17, 27, 49, 0.82) 0%, rgba(10, 17, 32, 0.92) 100%) !important;
            border: 1px solid var(--border-subtle) !important;
            border-radius: var(--radius-lg) !important;
            padding: 18px 20px !important;
            margin-bottom: 14px !important;
            box-shadow: var(--shadow-card) !important;
            backdrop-filter: blur(14px) !important;
            -webkit-backdrop-filter: blur(14px) !important;
            transition: transform 0.2s ease, border-color 0.2s ease, box-shadow 0.2s ease !important;
        }

        .glass-card:hover {
            transform: translateY(-2px);
            border-color: rgba(56, 189, 248, 0.34) !important;
            box-shadow: var(--shadow-card), var(--shadow-glow) !important;
        }

        .formula-callout {
            background: linear-gradient(135deg, rgba(14, 24, 45, 0.90), rgba(15, 23, 42, 0.78)) !important;
            border: 1px solid rgba(56, 189, 248, 0.24) !important;
            border-left: 3px solid var(--accent-cyan) !important;
            border-radius: var(--radius-md) !important;
            padding: 14px 18px !important;
            margin: 12px 0 !important;
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04) !important;
        }

        /* ===== METRİK KUTULARI (st.metric) ===== */
        [data-testid="stMetric"] {
            background: linear-gradient(160deg, rgba(16, 25, 46, 0.86) 0%, rgba(10, 16, 30, 0.94) 100%) !important;
            border: 1px solid var(--border-subtle) !important;
            border-radius: var(--radius-md) !important;
            padding: 14px 16px !important;
            box-shadow: var(--shadow-card) !important;
            transition: transform 0.2s ease, border-color 0.2s ease !important;
        }

        [data-testid="stMetric"]:hover {
            transform: translateY(-2px);
            border-color: rgba(56, 189, 248, 0.42) !important;
        }

        [data-testid="stMetricLabel"] {
            font-size: 0.78rem !important;
            font-weight: 600 !important;
            color: var(--text-muted) !important;
            text-transform: uppercase !important;
            letter-spacing: 0.04em !important;
        }

        [data-testid="stMetricValue"] {
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 1.48rem !important;
            font-weight: 700 !important;
            color: #FFFFFF !important;
        }

        [data-testid="stMetricDelta"] {
            font-size: 0.78rem !important;
            font-weight: 600 !important;
        }

        /* ===== BUTONLAR ===== */
        .stButton > button, .stDownloadButton > button {
            border-radius: 11px !important;
            font-weight: 700 !important;
            font-size: 0.87rem !important;
            letter-spacing: 0.01em !important;
            padding: 0.55rem 1.05rem !important;
            transition: all 0.18s cubic-bezier(0.22, 1, 0.36, 1) !important;
        }

        .stButton > button[kind="primary"] {
            background: linear-gradient(135deg, #06B6D4 0%, #2563EB 55%, #4F46E5 100%) !important;
            border: 1px solid rgba(103, 232, 249, 0.45) !important;
            color: #FFFFFF !important;
            box-shadow: 0 8px 22px -6px rgba(37, 99, 235, 0.65), inset 0 1px 0 rgba(255, 255, 255, 0.22) !important;
        }

        .stButton > button[kind="primary"]:hover {
            transform: translateY(-1.5px) !important;
            filter: brightness(1.08) !important;
            box-shadow: 0 12px 28px -6px rgba(34, 211, 238, 0.55), inset 0 1px 0 rgba(255, 255, 255, 0.3) !important;
        }

        .stButton > button[kind="secondary"],
        .stButton > button:not([kind="primary"]),
        .stDownloadButton > button {
            background: rgba(15, 23, 42, 0.78) !important;
            border: 1px solid rgba(148, 163, 184, 0.24) !important;
            color: #E2E8F0 !important;
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.05) !important;
        }

        .stButton > button[kind="secondary"]:hover,
        .stButton > button:not([kind="primary"]):hover,
        .stDownloadButton > button:hover {
            background: rgba(30, 41, 59, 0.92) !important;
            border-color: rgba(56, 189, 248, 0.55) !important;
            color: #67E8F9 !important;
            transform: translateY(-1px) !important;
        }

        /* ===== GİRİŞ ALANLARI (INPUT, TEXTAREA, SELECT) ===== */
        .stTextInput input,
        .stTextArea textarea,
        .stNumberInput input,
        [data-baseweb="select"] > div {
            background: rgba(7, 12, 25, 0.88) !important;
            border: 1px solid rgba(148, 163, 184, 0.22) !important;
            border-radius: 10px !important;
            color: #F8FAFC !important;
            font-family: 'JetBrains Mono', monospace !important;
            font-size: 0.88rem !important;
            transition: border-color 0.18s ease, box-shadow 0.18s ease !important;
        }

        .stTextInput input:focus,
        .stTextArea textarea:focus,
        .stNumberInput input:focus,
        [data-baseweb="select"] > div:focus-within {
            border-color: var(--accent-cyan) !important;
            box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.18) !important;
            outline: none !important;
        }

        /* 4x4 Matris Kutularını Ortala ve Keskinleştir */
        [data-testid="stVerticalBlock"]:has(.mat-bracket-marker) .stTextInput input {
            text-align: center !important;
            font-weight: 700 !important;
            padding: 0.35rem 0.2rem !important;
            color: #67E8F9 !important;
            background: rgba(11, 18, 36, 0.92) !important;
        }

        /* ===== TABLOLAR (PRO TABLE) ===== */
        .pro-table-wrap {
            overflow-x: auto !important;
            border-radius: var(--radius-md) !important;
            border: 1px solid var(--border-subtle) !important;
            background: rgba(9, 15, 29, 0.85) !important;
            box-shadow: var(--shadow-card) !important;
            margin: 10px 0 14px 0 !important;
        }

        .pro-table {
            width: 100% !important;
            border-collapse: collapse !important;
            font-size: 0.85rem !important;
        }

        .pro-table thead tr {
            background: linear-gradient(90deg, rgba(30, 41, 59, 0.82), rgba(15, 23, 42, 0.92)) !important;
            border-bottom: 1px solid rgba(56, 189, 248, 0.25) !important;
        }

        .pro-table th {
            padding: 11px 14px !important;
            text-align: left !important;
            font-size: 0.74rem !important;
            font-weight: 700 !important;
            text-transform: uppercase !important;
            letter-spacing: 0.06em !important;
            color: #94A3B8 !important;
        }

        .pro-table td {
            padding: 10px 14px !important;
            border-bottom: 1px solid rgba(148, 163, 184, 0.09) !important;
            color: #E2E8F0 !important;
            vertical-align: middle !important;
        }

        .pro-table tbody tr:last-child td {
            border-bottom: none !important;
        }

        .pro-table tbody tr:hover {
            background: rgba(56, 189, 248, 0.06) !important;
        }

        /* ===== DURUM ROZETLERİ (PILLS) ===== */
        .pill {
            display: inline-flex !important;
            align-items: center !important;
            gap: 5px !important;
            padding: 3px 10px !important;
            border-radius: 999px !important;
            font-size: 0.76rem !important;
            font-weight: 700 !important;
            white-space: nowrap !important;
        }

        .pill-emerald {
            background: rgba(16, 185, 129, 0.16) !important;
            color: #6EE7B7 !important;
            border: 1px solid rgba(52, 211, 153, 0.42) !important;
        }

        .pill-rose {
            background: rgba(244, 63, 94, 0.16) !important;
            color: #FDA4AF !important;
            border: 1px solid rgba(251, 113, 133, 0.45) !important;
        }

        .pill-amber {
            background: rgba(245, 158, 11, 0.16) !important;
            color: #FDE68A !important;
            border: 1px solid rgba(251, 191, 36, 0.45) !important;
        }

        .pill-cyan {
            background: rgba(6, 182, 212, 0.16) !important;
            color: #67E8F9 !important;
            border: 1px solid rgba(34, 211, 238, 0.45) !important;
        }

        /* ===== SEKMELER, EXPANDER VE GRAFİK ÇERÇEVELERİ ===== */
        .stTabs [data-baseweb="tab-list"] {
            gap: 6px !important;
            background: rgba(10, 16, 30, 0.72) !important;
            padding: 5px !important;
            border-radius: 12px !important;
            border: 1px solid var(--border-subtle) !important;
        }

        .stTabs [data-baseweb="tab"] {
            border-radius: 9px !important;
            padding: 8px 16px !important;
            font-weight: 700 !important;
            color: var(--text-muted) !important;
            transition: all 0.18s ease !important;
        }

        .stTabs [aria-selected="true"] {
            background: linear-gradient(135deg, rgba(6, 182, 212, 0.22), rgba(79, 70, 229, 0.24)) !important;
            color: #FFFFFF !important;
            border: 1px solid rgba(56, 189, 248, 0.4) !important;
        }

        [data-testid="stExpander"] {
            background: rgba(11, 18, 34, 0.78) !important;
            border: 1px solid var(--border-subtle) !important;
            border-radius: var(--radius-md) !important;
            overflow: hidden !important;
        }

        [data-testid="stPyplot"] {
            background: rgba(10, 18, 34, 0.92) !important;
            border: 1px solid var(--border-subtle) !important;
            border-radius: var(--radius-lg) !important;
            padding: 10px !important;
            margin: 10px 0 14px 0 !important;
            box-shadow: var(--shadow-card) !important;
        }

        /* ===== UYARI / BİLGİ KUTULARI ===== */
        [data-testid="stAlert"] {
            border-radius: var(--radius-md) !important;
            backdrop-filter: blur(10px) !important;
        }

        /* ===== MOBİL UYUMLULUK ===== */
        @media (max-width: 768px) {
            .block-container {
                padding-left: 0.9rem !important;
                padding-right: 0.9rem !important;
                padding-top: 1.6rem !important;
            }
            .step-frame-header {
                padding: 12px 14px !important;
            }
            .step-title {
                font-size: 0.96rem !important;
            }
            [data-testid="stMetricValue"] {
                font-size: 1.2rem !important;
            }
            .glass-card {
                padding: 14px !important;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )
