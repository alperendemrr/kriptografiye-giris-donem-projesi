import html
import json
import random
import time
from typing import Any, Dict, List, Optional, Tuple

import matplotlib.pyplot as plt
import numpy as np
import streamlit as st
import streamlit.components.v1 as components

from hibrit_sifre import (
    AES_SBOX,
    KMH128,
    VARSAYILAN_HILL_4X4,
    Matris4x4,
    cig_etkisi_testi,
    gf_mul,
    hill_matris_analiz_gf,
    istatistiksel_testler,
)

st.set_page_config(
    page_title="KMH-128 | Modern CBC Hibrit Kriptosistem",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# =============================================================================
# OTURUM DURUMU VE TEK-TIK KONTROL FONKSİYONLARI
# =============================================================================

DEFAULT_LFSR_HEX = "A3F19C4E7B20D58614E9B3C2705A8D6F"

DEFAULT_STATE: Dict[str, Any] = {
    "aktif_sayfa": "metin",
    "aktif_asama": 1,
    "yukari_kaydir": False,
    "key_lfsr": DEFAULT_LFSR_HEX,
    "key_rounds": 10,
    "enc_ct_out": "",
    "enc_iv_out": "",
    "dec_ct_in": "",
    "dec_iv_in": "",
    "dec_lfsr_in": DEFAULT_LFSR_HEX,
    "dec_plain_out": "",
    "son_cig": 0.0,
}

for _r in range(4):
    for _c in range(4):
        DEFAULT_STATE[f"mat_{_r}_{_c}"] = str(VARSAYILAN_HILL_4X4[_r][_c])

for _k, _v in DEFAULT_STATE.items():
    st.session_state.setdefault(_k, _v)

if st.session_state["aktif_sayfa"] not in ("metin", "adim", "test"):
    st.session_state["aktif_sayfa"] = "metin"


def sayfa_sec(sayfa_id: str) -> None:
    st.session_state["aktif_sayfa"] = sayfa_id
    st.session_state["yukari_kaydir"] = True


def asama_sec(asama_no: int) -> None:
    st.session_state["aktif_asama"] = max(1, min(4, asama_no))
    st.session_state["yukari_kaydir"] = True


def aes_matrisi_yukle() -> None:
    for r in range(4):
        for c in range(4):
            st.session_state[f"mat_{r}_{c}"] = str(VARSAYILAN_HILL_4X4[r][c])


def rastgele_tersinir_matris_uret() -> None:
    while True:
        M: Matris4x4 = [[random.randint(1, 255) for _ in range(4)] for _ in range(4)]
        if hill_matris_analiz_gf(M)["tersinir"]:
            for r in range(4):
                for c in range(4):
                    st.session_state[f"mat_{r}_{c}"] = str(M[r][c])
            break


def rastgele_lfsr_uret() -> None:
    while True:
        val = random.getrandbits(128)
        if val != 0:
            hx = f"{val:032X}"
            st.session_state["key_lfsr"] = hx
            st.session_state["dec_lfsr_in"] = hx
            break


def dogru_anahtari_yukle() -> None:
    st.session_state["dec_lfsr_in"] = st.session_state["key_lfsr"]


def tek_bit_boz_anahtar() -> None:
    mevcut = str(st.session_state.get("key_lfsr", DEFAULT_LFSR_HEX)).strip().upper()
    if len(mevcut) == 32:
        try:
            bozuk_val = int(mevcut, 16) ^ 1
            if bozuk_val == 0:
                bozuk_val = 2
            st.session_state["dec_lfsr_in"] = f"{bozuk_val:032X}"
        except ValueError:
            pass


def hucrelerden_matris_oku() -> Tuple[Optional[Matris4x4], Optional[str]]:
    matris: Matris4x4 = []
    for r in range(4):
        satir: List[int] = []
        for c in range(4):
            ham = str(st.session_state.get(f"mat_{r}_{c}", "")).strip()
            if not ham:
                return None, f"({r + 1},{c + 1}) hücresi boş bırakılamaz."
            try:
                val = int(ham, 16) if ham.lower().startswith("0x") else int(ham)
            except ValueError:
                return None, f"({r + 1},{c + 1}) hücresinde geçersiz sayı: '{ham}'"
            if not (0 <= val <= 255):
                return None, f"({r + 1},{c + 1}) değeri 0–255 aralığında olmalıdır."
            satir.append(val)
        matris.append(satir)
    return matris, None


def byte_etiketleri_olustur(metin: str, tamamlanmis: bytes) -> List[str]:
    etiketler: List[str] = []
    for ch in metin:
        b_arr = ch.encode("utf-8")
        safe_ch = html.escape(ch)
        if len(b_arr) == 1:
            etiketler.append(f"'{safe_ch}'")
        else:
            for idx in range(len(b_arr)):
                etiketler.append(f"'{safe_ch}'({idx + 1}/{len(b_arr)})")
    while len(etiketler) < len(tamamlanmis):
        etiketler.append("Pad")
    return etiketler


def sayfayi_yukari_kaydir() -> None:
    """Aşama veya sekme değiştiğinde ana sayfayı doğrudan en tepeye alır."""
    nonce = time.time_ns()
    components.html(
        f"""<!-- scroll-{nonce} -->
        <script>
        function goTop() {{
            try {{
                const doc = window.parent.document;
                const targets = [
                    doc.querySelector('[data-testid="stAppViewContainer"]'),
                    doc.querySelector('[data-testid="stMain"]'),
                    doc.querySelector('section.main'),
                    doc.documentElement,
                    doc.body
                ];
                targets.forEach(el => {{ if (el) el.scrollTop = 0; }});
                window.parent.scrollTo({{ top: 0, behavior: 'instant' }});
            }} catch (e) {{}}
        }}
        goTop();
        setTimeout(goTop, 60);
        setTimeout(goTop, 180);
        </script>
        """,
        height=0,
    )


# =============================================================================
# ÖZEL CSS — MODERN, MOBİL UYUMLU, SIFIR ÜST ÜSTE BİNME
# =============================================================================

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;600;700;800&display=swap');

:root {
    --border-soft: rgba(148, 163, 184, 0.22);
    --text-bright: #F8FAFC;
    --text-body: #E2E8F0;
}

@keyframes fadeSlideUp {
    from { opacity: 0; transform: translateY(10px); }
    to { opacity: 1; transform: translateY(0); }
}

@keyframes flowDash {
    to { stroke-dashoffset: -28; }
}

@keyframes statusDot {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.45; transform: scale(1.25); }
}

@keyframes shimmerSweep {
    0% { left: -120%; }
    100% { left: 140%; }
}

html, body, [data-testid="stAppViewContainer"] {
    background: radial-gradient(ellipse at 18% 0%, #13203D 0%, #070C18 52%, #050810 100%) !important;
    color: var(--text-bright) !important;
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-size: 16px !important;
}

p, li, span, label, .stMarkdown {
    color: var(--text-body);
    line-height: 1.62;
}

h1, h2, h3, h4, h5 {
    color: var(--text-bright) !important;
    font-weight: 800 !important;
    letter-spacing: -0.015em !important;
}

[data-testid="stWidgetLabel"] p,
[data-testid="stCaptionContainer"] p,
.stRadio label p,
.stCheckbox label p {
    color: #E2E8F0 !important;
    font-size: 0.94rem !important;
    font-weight: 600 !important;
}

[data-testid="stHeader"] {
    background: rgba(6, 10, 20, 0.82) !important;
    backdrop-filter: blur(12px);
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0B1325 0%, #070C18 100%) !important;
    border-right: 1px solid rgba(56, 189, 248, 0.22) !important;
}

/* Iframe dış kapsayıcıları yüksekliği asla kilitlemesin (üst üste binmeyi önler) */
[data-testid="stElementContainer"]:has(iframe),
[data-testid="stIFrame"] {
    height: auto !important;
    overflow: visible !important;
}

[data-testid="stElementContainer"]:has(iframe) iframe {
    display: block !important;
    width: 100% !important;
    border: none !important;
}

/* Sol Menüde Gerçek 4x4 Matris Çerçevesi */
[data-testid="stElementContainer"]:has(.mat-bracket-marker) {
    height: 0 !important;
    min-height: 0 !important;
    margin: 0 !important;
    padding: 0 !important;
    overflow: hidden !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .mat-bracket-marker) {
    background: rgba(6, 12, 24, 0.78);
    border-left: 3.5px solid #FB7185;
    border-right: 3.5px solid #FB7185;
    border-top: 1px solid rgba(251, 113, 133, 0.28);
    border-bottom: 1px solid rgba(251, 113, 133, 0.28);
    border-radius: 12px;
    padding: 10px 10px 8px 10px;
    gap: 6px !important;
    margin-bottom: 8px;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .mat-bracket-marker) [data-testid="stHorizontalBlock"] {
    display: grid !important;
    grid-template-columns: repeat(4, minmax(0, 1fr)) !important;
    gap: 6px !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .mat-bracket-marker) [data-testid="stColumn"] {
    width: 100% !important;
    min-width: 0 !important;
    flex: unset !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .mat-bracket-marker) .stTextInput {
    margin-bottom: 0 !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .mat-bracket-marker) .stTextInput input {
    text-align: center !important;
    padding: 7px 2px !important;
    font-weight: 800 !important;
    font-size: 0.94rem !important;
    border-radius: 8px !important;
    background-color: #111C33 !important;
    border: 1.5px solid rgba(251, 113, 133, 0.35) !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .mat-bracket-marker) .stTextInput input:focus {
    border-color: #22D3EE !important;
    box-shadow: 0 0 0 2px rgba(34, 211, 238, 0.28) !important;
}

.stTextInput input, .stTextArea textarea, div[data-baseweb="select"] > div {
    background-color: #091122 !important;
    color: #FFFFFF !important;
    border: 1.5px solid rgba(56, 189, 248, 0.34) !important;
    border-radius: 11px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.94rem !important;
}

.stTextInput input:focus, .stTextArea textarea:focus {
    border-color: #22D3EE !important;
    box-shadow: 0 0 0 3px rgba(34, 211, 238, 0.22) !important;
}

.stButton > button {
    position: relative;
    overflow: hidden;
    border-radius: 13px !important;
    font-weight: 700 !important;
    font-size: 0.94rem !important;
    padding: 0.68rem 1.05rem !important;
    transition: all 0.22s cubic-bezier(0.22, 1, 0.36, 1) !important;
}

.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #0891B2 0%, #2563EB 54%, #4F46E5 100%) !important;
    color: #FFFFFF !important;
    border: 1.5px solid rgba(103, 232, 249, 0.75) !important;
    box-shadow: 0 8px 24px rgba(14, 165, 233, 0.38) !important;
}

.stButton > button[kind="primary"]::after {
    content: "";
    position: absolute;
    top: 0;
    left: -120%;
    width: 60%;
    height: 100%;
    background: linear-gradient(90deg, transparent, rgba(255, 255, 255, 0.26), transparent);
    transform: skewX(-22deg);
}

.stButton > button[kind="primary"]:hover {
    transform: translateY(-2px);
    box-shadow: 0 12px 30px rgba(6, 182, 212, 0.52) !important;
    border-color: #A5F3FC !important;
}

.stButton > button[kind="primary"]:hover::after {
    animation: shimmerSweep 0.75s ease forwards;
}

.stButton > button[kind="secondary"] {
    background: linear-gradient(145deg, #15223B 0%, #0E172A 100%) !important;
    color: #E2E8F0 !important;
    border: 1.5px solid rgba(148, 163, 184, 0.3) !important;
    box-shadow: 0 4px 14px rgba(0, 0, 0, 0.28) !important;
}

.stButton > button[kind="secondary"]:hover {
    transform: translateY(-2px);
    background: linear-gradient(145deg, #1E3258 0%, #142340 100%) !important;
    border-color: #38BDF8 !important;
    color: #FFFFFF !important;
    box-shadow: 0 8px 22px rgba(56, 189, 248, 0.24) !important;
}

[data-testid="stMetric"] {
    background: linear-gradient(150deg, rgba(17, 28, 51, 0.96), rgba(11, 18, 34, 0.94));
    border: 1px solid rgba(56, 189, 248, 0.26);
    border-radius: 15px;
    padding: 16px 20px;
    box-shadow: 0 8px 22px rgba(0, 0, 0, 0.3);
    animation: fadeSlideUp 0.35s ease both;
}

[data-testid="stMetricLabel"] p {
    color: #CBD5E1 !important;
    font-size: 0.9rem !important;
    font-weight: 700 !important;
}

[data-testid="stMetricValue"] {
    color: #FFFFFF !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 1.7rem !important;
    font-weight: 800 !important;
}

.hero-banner {
    background: linear-gradient(130deg, rgba(15, 23, 42, 0.98) 0%, rgba(28, 30, 74, 0.92) 52%, rgba(8, 54, 72, 0.94) 100%);
    border: 1px solid rgba(56, 189, 248, 0.38);
    border-radius: 20px;
    padding: 20px 26px;
    margin-bottom: 16px;
    box-shadow: 0 14px 36px rgba(0, 0, 0, 0.42);
    animation: fadeSlideUp 0.4s ease both;
}

.hero-title {
    font-size: 1.92rem;
    font-weight: 800;
    letter-spacing: -0.025em;
    background: linear-gradient(90deg, #FFFFFF 0%, #67E8F9 52%, #C7D2FE 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin: 0 0 6px 0;
}

.hero-sub {
    color: #E2E8F0;
    font-size: 0.96rem;
    margin: 0 0 14px 0;
    line-height: 1.55;
}

.badge-row { display: flex; flex-wrap: wrap; gap: 8px; }

.pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 12px;
    border-radius: 999px;
    font-size: 0.78rem;
    font-weight: 700;
    font-family: 'JetBrains Mono', monospace;
}

.pill-cyan { background: rgba(34, 211, 238, 0.16); color: #A5F3FC; border: 1px solid rgba(34, 211, 238, 0.45); }
.pill-amber { background: rgba(251, 191, 36, 0.16); color: #FEF08A; border: 1px solid rgba(251, 191, 36, 0.45); }
.pill-indigo { background: rgba(129, 140, 248, 0.2); color: #E0E7FF; border: 1px solid rgba(129, 140, 248, 0.5); }
.pill-emerald { background: rgba(52, 211, 153, 0.16); color: #A7F3D0; border: 1px solid rgba(52, 211, 153, 0.45); }

.nav-bar-label {
    font-size: 0.78rem;
    font-weight: 800;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    color: #67E8F9;
    margin: 4px 0 8px 2px;
}

.nav-divider {
    height: 2px;
    background: linear-gradient(90deg, rgba(34, 211, 238, 0.65), rgba(99, 102, 241, 0.45), transparent);
    border-radius: 999px;
    margin: 10px 0 22px 0;
}

.progress-track {
    width: 100%;
    height: 7px;
    background: rgba(30, 41, 59, 0.9);
    border-radius: 999px;
    overflow: hidden;
    margin: 8px 0 18px 0;
    border: 1px solid rgba(148, 163, 184, 0.2);
}

.progress-fill {
    height: 100%;
    background: linear-gradient(90deg, #06B6D4, #3B82F6, #818CF8);
    border-radius: 999px;
    transition: width 0.35s ease;
    box-shadow: 0 0 12px rgba(34, 211, 238, 0.6);
}

.step-frame-header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 10px;
    background: linear-gradient(95deg, var(--step-bg, rgba(34, 211, 238, 0.16)), rgba(15, 23, 42, 0.95));
    border: 1.5px solid var(--step-color, #22D3EE);
    border-left: 6px solid var(--step-color, #22D3EE);
    border-radius: 14px;
    padding: 13px 18px;
    margin-top: 8px;
    margin-bottom: 10px;
    box-shadow: 0 6px 20px rgba(0, 0, 0, 0.28);
    animation: fadeSlideUp 0.35s ease both;
}

.step-badge {
    display: inline-flex;
    align-items: center;
    background: var(--step-color, #22D3EE);
    color: #06101D;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
    font-weight: 800;
    padding: 4px 10px;
    border-radius: 8px;
    margin-right: 10px;
    letter-spacing: 0.04em;
}

.step-title { font-size: 1.06rem; font-weight: 800; color: #FFFFFF; }
.step-sub { font-size: 0.86rem; color: #CBD5E1; font-weight: 600; }

.step-connector {
    display: flex;
    align-items: center;
    justify-content: center;
    gap: 12px;
    margin: 14px 0 10px 0;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.84rem;
    font-weight: 700;
}

.step-connector-line {
    flex: 1;
    height: 1px;
    background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.45), transparent);
}

.step-arrow-pill {
    background: rgba(14, 165, 233, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.45);
    color: #7DD3FC;
    padding: 4px 14px;
    border-radius: 999px;
}

.status-box {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    border-radius: 11px;
    font-size: 0.84rem;
    font-weight: 700;
    margin-top: 8px;
}

.status-ok { background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(52, 211, 153, 0.45); color: #A7F3D0; }
.status-err { background: rgba(244, 63, 94, 0.15); border: 1px solid rgba(251, 113, 133, 0.5); color: #FECDD3; }
.dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; animation: statusDot 1.6s ease-in-out infinite; }

.glass-card {
    background: rgba(14, 23, 41, 0.92);
    border: 1px solid var(--border-soft);
    border-radius: 16px;
    padding: 16px 20px;
    margin: 12px 0;
    box-shadow: 0 10px 26px rgba(0, 0, 0, 0.28);
    animation: fadeSlideUp 0.35s ease both;
}

.formula-callout {
    background: linear-gradient(95deg, rgba(6, 182, 212, 0.14), rgba(79, 70, 229, 0.09));
    border-left: 4px solid #22D3EE;
    border-radius: 0 12px 12px 0;
    padding: 13px 16px;
    margin: 10px 0 12px 0;
    font-size: 0.95rem;
    color: #F1F5F9;
    line-height: 1.72;
}

.mono {
    font-family: 'JetBrains Mono', monospace;
    color: #67E8F9;
    font-weight: 700;
    background: rgba(8, 51, 68, 0.58);
    padding: 2px 7px;
    border-radius: 6px;
}

.flow-line { stroke-dasharray: 8 6; animation: flowDash 1.1s linear infinite; }
.stage-node { transition: transform 0.22s ease, filter 0.22s ease; transform-box: fill-box; transform-origin: center; }
.stage-node:hover { transform: translateY(-4px) scale(1.03); filter: drop-shadow(0 0 10px rgba(56, 189, 248, 0.55)); }

.eq-strip {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: center;
    gap: 14px;
    background: rgba(7, 12, 24, 0.86);
    border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 16px;
    padding: 18px 14px;
    margin: 10px 0;
    animation: fadeSlideUp 0.32s ease both;
}

.eq-op {
    font-size: 1.7rem;
    font-weight: 800;
    color: #67E8F9;
    font-family: 'JetBrains Mono', monospace;
    padding: 0 4px;
}

.mat-card {
    background: linear-gradient(160deg, #13203A 0%, #0D1629 100%);
    border: 1px solid rgba(148, 163, 184, 0.28);
    border-top: 3.5px solid var(--mat-accent, #22D3EE);
    border-radius: 14px;
    padding: 11px 14px 13px 14px;
    text-align: center;
    box-shadow: 0 8px 20px rgba(0, 0, 0, 0.32);
}

.mat-src {
    display: inline-block;
    font-size: 0.7rem;
    font-weight: 800;
    color: var(--mat-accent, #22D3EE);
    background: rgba(15, 23, 42, 0.85);
    border: 1px solid var(--mat-accent, #22D3EE);
    border-radius: 999px;
    padding: 2px 9px;
    margin-bottom: 5px;
}

.mat-title { font-size: 0.88rem; font-weight: 800; color: #F8FAFC; margin-bottom: 8px; }

.mat4-grid {
    display: inline-grid;
    grid-template-columns: repeat(4, 44px);
    gap: 5px;
    padding: 7px 9px;
    border-left: 3px solid var(--mat-accent, #22D3EE);
    border-right: 3px solid var(--mat-accent, #22D3EE);
    border-radius: 8px;
    background: rgba(2, 6, 23, 0.65);
}

.mat-cell {
    background: rgba(30, 41, 59, 0.92);
    color: #FFFFFF;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.88rem;
    font-weight: 800;
    padding: 6px 2px;
    border-radius: 6px;
    border: 1px solid rgba(148, 163, 184, 0.22);
}

.block-strip { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 12px; }
.byte-block { background: #0A1222; border: 1px solid rgba(56, 189, 248, 0.34); border-radius: 12px; padding: 10px 12px; width: 100%; }
.byte-block-lbl { font-size: 0.84rem; font-weight: 800; color: #93C5FD; margin-bottom: 8px; }
.byte-grid16 { display: grid; grid-template-columns: repeat(auto-fit, minmax(92px, 1fr)); gap: 6px; }
.b-chip {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.8rem;
    font-weight: 700;
    padding: 5px 7px;
    border-radius: 7px;
    background: #172554;
    color: #E0F2FE;
    border: 1px solid rgba(56, 189, 248, 0.45);
    text-align: center;
}
.b-chip-pad { background: #451A03; color: #FEF08A; border: 1px solid rgba(251, 191, 36, 0.6); }

.pro-table-wrap { overflow-x: auto; border-radius: 13px; border: 1px solid rgba(148, 163, 184, 0.26); background: #0A1222; margin: 12px 0; }
.pro-table { width: 100%; border-collapse: collapse; font-size: 0.92rem; font-family: 'JetBrains Mono', monospace; }
.pro-table th { background: #14223E; color: #BAE6FD; padding: 11px 8px; text-align: center; font-weight: 800; border-bottom: 1.5px solid rgba(56, 189, 248, 0.28); }
.pro-table td { padding: 9px 7px; text-align: center; color: #F1F5F9; border-bottom: 1px solid rgba(148, 163, 184, 0.12); }
.pro-table tr:hover td { background: rgba(34, 211, 238, 0.09); }

.sbox-table { width: 100%; table-layout: fixed; border-collapse: collapse; font-family: 'JetBrains Mono', monospace; font-size: 0.8rem; text-align: center; background: #080E1B; }
.sbox-table th { background: #152442; color: #CBD5E1; padding: 6px 2px; font-weight: 800; border: 1px solid rgba(148, 163, 184, 0.18); }
.sbox-table td { padding: 5px 2px; color: #CBD5E1; border: 1px solid rgba(148, 163, 184, 0.12); }
.sbox-rc { background: rgba(34, 211, 238, 0.16) !important; color: #FFFFFF !important; font-weight: 700; }
.sbox-hdr-hi { background: rgba(251, 191, 36, 0.34) !important; color: #FEF08A !important; font-weight: 900; }
.sbox-hit { background: #10B981 !important; color: #022C22 !important; font-weight: 900; box-shadow: 0 0 12px rgba(16, 185, 129, 0.85); }
</style>
"""


def render_html(html_str: str) -> None:
    cleaned = "\n".join(line.strip() for line in html_str.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


render_html(CUSTOM_CSS)


# =============================================================================
# GÖRSEL BİLEŞENLER
# =============================================================================

def render_step_header(rozet: str, baslik: str, alt_bilgi: str, renk: str, bg_rgba: str) -> None:
    render_html(f"""
    <div class="step-frame-header" style="--step-color:{renk};--step-bg:{bg_rgba};">
    <div>
    <span class="step-badge">{rozet}</span>
    <span class="step-title">{baslik}</span>
    </div>
    <span class="step-sub">{alt_bilgi}</span>
    </div>
    """)


def render_step_connector(etiket: str = "▼ Sonraki Adıma Geçiş") -> None:
    render_html(f"""
    <div class="step-connector">
    <div class="step-connector-line"></div>
    <span class="step-arrow-pill">{etiket}</span>
    <div class="step-connector-line"></div>
    </div>
    """)


def render_pipeline_svg(tur_sayisi: int) -> None:
    svg = f"""
    <div class="glass-card" style="padding:14px 16px 10px 16px;">
    <svg viewBox="0 0 960 142" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family:'Plus Jakarta Sans',sans-serif;">
    <defs>
    <marker id="arrFlow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#38BDF8"/>
    </marker>
    <linearGradient id="gPanel" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0%" stop-color="#172554" stop-opacity="0.55"/>
    <stop offset="100%" stop-color="#0B1220" stop-opacity="0.92"/>
    </linearGradient>
    </defs>

    <rect x="294" y="10" width="464" height="118" rx="16" fill="url(#gPanel)" stroke="#38BDF8" stroke-dasharray="7 5" stroke-width="1.6" stroke-opacity="0.72"/>
    <text x="526" y="31" fill="#A5F3FC" font-size="12.5" font-weight="800" text-anchor="middle" letter-spacing="0.4">TEKRARLANAN ŞİFRELEME TURU (r = 1 .. {tur_sayisi})</text>

    <g class="stage-node">
    <rect x="8" y="46" width="118" height="62" rx="12" fill="#0F172A" stroke="#94A3B8" stroke-width="1.8"/>
    <text x="67" y="72" fill="#FFFFFF" font-size="13" font-weight="800" text-anchor="middle">Açık Blok Pᵢ</text>
    <text x="67" y="93" fill="#CBD5E1" font-size="10.8" font-weight="600" text-anchor="middle">4×4 (128-bit)</text>
    </g>
    <line class="flow-line" x1="126" y1="77" x2="152" y2="77" stroke="#38BDF8" stroke-width="2.4" marker-end="url(#arrFlow)"/>

    <g class="stage-node">
    <rect x="156" y="46" width="118" height="62" rx="12" fill="#172554" stroke="#60A5FA" stroke-width="1.8"/>
    <text x="215" y="72" fill="#EFF6FF" font-size="12.5" font-weight="800" text-anchor="middle">CBC XOR</text>
    <text x="215" y="93" fill="#BAE6FD" font-size="10.8" font-weight="600" text-anchor="middle">IV / Cᵢ₋₁ (16B)</text>
    </g>
    <line class="flow-line" x1="274" y1="77" x2="306" y2="77" stroke="#38BDF8" stroke-width="2.4" marker-end="url(#arrFlow)"/>

    <g class="stage-node">
    <rect x="310" y="46" width="128" height="62" rx="12" fill="#2E1065" stroke="#A78BFA" stroke-width="1.8"/>
    <text x="374" y="72" fill="#F5F3FF" font-size="12.5" font-weight="800" text-anchor="middle">1. XOR Kᵣ</text>
    <text x="374" y="93" fill="#DDD6FE" font-size="10.6" font-weight="600" text-anchor="middle">128b Filtreli LFSR</text>
    </g>
    <line class="flow-line" x1="438" y1="77" x2="458" y2="77" stroke="#38BDF8" stroke-width="2.4" marker-end="url(#arrFlow)"/>

    <g class="stage-node">
    <rect x="462" y="46" width="124" height="62" rx="12" fill="#064E3B" stroke="#34D399" stroke-width="1.8"/>
    <text x="524" y="72" fill="#ECFDF5" font-size="12.5" font-weight="800" text-anchor="middle">2. S-Kutusu</text>
    <text x="524" y="93" fill="#A7F3D0" font-size="10.8" font-weight="600" text-anchor="middle">AES Karıştırma</text>
    </g>
    <line class="flow-line" x1="586" y1="77" x2="606" y2="77" stroke="#38BDF8" stroke-width="2.4" marker-end="url(#arrFlow)"/>

    <g class="stage-node">
    <rect x="610" y="46" width="134" height="62" rx="12" fill="#4C0519" stroke="#FB7185" stroke-width="1.8"/>
    <text x="677" y="72" fill="#FFF1F2" font-size="12.5" font-weight="800" text-anchor="middle">3. (A·S)ᵀ</text>
    <text x="677" y="93" fill="#FECDD3" font-size="10.8" font-weight="600" text-anchor="middle">GF(2⁸) 4×4 Hill</text>
    </g>
    <line class="flow-line" x1="744" y1="77" x2="788" y2="77" stroke="#38BDF8" stroke-width="2.4" marker-end="url(#arrFlow)"/>

    <g class="stage-node">
    <rect x="792" y="46" width="158" height="62" rx="12" fill="#083344" stroke="#22D3EE" stroke-width="2.2"/>
    <text x="871" y="72" fill="#ECFEFF" font-size="12.5" font-weight="800" text-anchor="middle">Son XOR K_{tur_sayisi + 1}</text>
    <text x="871" y="93" fill="#A5F3FC" font-size="10.8" font-weight="700" text-anchor="middle">→ Şifreli Blok Cᵢ</text>
    </g>
    </svg>
    </div>
    """
    render_html(svg)


def render_interactive_lfsr_studio(sifreleyici: KMH128) -> None:
    """
    128-bit Doğrusal Olmayan Filtreli LFSR stüdyosu.
    Dış kapsayıcıyı dinamik boyutlandırarak masaüstü ve mobilde üst üste binmeyi önler.
    """
    toplam_anahtar = len(sifreleyici.tur_anahtarlari)
    keys_payload: List[Dict[str, Any]] = []
    for k_idx in range(toplam_anahtar):
        kayitlar = sifreleyici.anahtar_uretim_izi[k_idx]
        keys_payload.append({
            "round": k_idx + 1,
            "is_final": k_idx == sifreleyici.tur_sayisi,
            "matrix": sifreleyici.tur_anahtarlari[k_idx],
            "bytes": kayitlar,
        })

    payload_json = json.dumps({"keys": keys_payload}, ensure_ascii=False)

    template = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&family=JetBrains+Mono:wght@600;700;800&display=swap');
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body {
    width: 100%;
    background: transparent;
    color: #F8FAFC;
    font-family: 'Plus Jakarta Sans', sans-serif;
    overflow: hidden;
    padding: 2px;
}
.studio {
    width: 100%;
    background: linear-gradient(160deg, #0D172B 0%, #091121 100%);
    border: 1px solid rgba(56, 189, 248, 0.34);
    border-radius: 16px;
    padding: 15px 16px;
    box-shadow: 0 12px 28px rgba(0, 0, 0, 0.35);
}
.toolbar {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 10px; margin-bottom: 11px; padding-bottom: 10px;
    border-bottom: 1px solid rgba(148, 163, 184, 0.18);
}
.title-grp h3 { font-size: 1.02rem; font-weight: 800; color: #FFFFFF; margin-bottom: 2px; }
.title-grp p { font-size: 0.81rem; color: #CBD5E1; }
.btn-grp { display: flex; flex-wrap: wrap; gap: 6px; }
.btn {
    border: 1px solid rgba(148, 163, 184, 0.34);
    background: linear-gradient(145deg, #172542, #101A30);
    color: #F8FAFC; font-family: 'Plus Jakarta Sans', sans-serif;
    font-size: 0.81rem; font-weight: 700; padding: 7px 11px;
    border-radius: 10px; cursor: pointer; transition: all 0.18s ease;
}
.btn:hover { transform: translateY(-2px); border-color: #38BDF8; }
.btn-play {
    background: linear-gradient(135deg, #0891B2, #2563EB, #4F46E5);
    border-color: rgba(103, 232, 249, 0.65); min-width: 132px;
}
.btn-play.playing { background: linear-gradient(135deg, #D97706, #EA580C); border-color: #FDE68A; }

.ktabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
.ktab {
    border: 1px solid rgba(148, 163, 184, 0.32);
    background: #111C33; color: #CBD5E1;
    font-family: 'JetBrains Mono', monospace; font-size: 0.78rem; font-weight: 800;
    padding: 5px 10px; border-radius: 9px; cursor: pointer; transition: all 0.18s ease;
}
.ktab:hover { border-color: #38BDF8; color: #FFFFFF; }
.ktab.active {
    background: linear-gradient(135deg, #0891B2, #4F46E5);
    border-color: #67E8F9; color: #FFFFFF;
}

.visual-grid {
    display: grid;
    grid-template-columns: 1.55fr 1fr;
    gap: 12px;
    margin-bottom: 12px;
}
@media (max-width: 820px) {
    .visual-grid { grid-template-columns: 1fr; }
}
.box {
    background: rgba(6, 11, 22, 0.8);
    border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 13px;
    padding: 12px 13px;
    min-width: 0;
}
.box-lbl {
    font-size: 0.74rem; font-weight: 800; letter-spacing: 0.06em; text-transform: uppercase;
    color: #93C5FD; margin-bottom: 8px;
}
.reg16 {
    display: grid;
    grid-template-columns: repeat(8, minmax(0, 1fr));
    gap: 5px;
    margin-bottom: 10px;
}
@media (max-width: 520px) {
    .reg16 { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}
.rcell {
    background: #0F172A; border: 1px solid #334155; border-radius: 7px;
    padding: 5px 2px; text-align: center; font-family: 'JetBrains Mono', monospace;
}
.rcell.tap { background: #352105; border-color: #FBBF24; }
.rcell.sag { background: #1E1B4B; border-color: #818CF8; }
.r-idx { font-size: 0.6rem; color: #94A3B8; font-weight: 700; display: block; }
.r-val { font-size: 0.84rem; color: #FFFFFF; font-weight: 800; }
.rcell.tap .r-val { color: #FEF08A; }
.rcell.sag .r-val { color: #E0E7FF; }

.filter-flow {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: center; gap: 6px;
    background: rgba(15, 23, 42, 0.9); border: 1px solid rgba(56, 189, 248, 0.25);
    border-radius: 10px; padding: 9px 8px; font-family: 'JetBrains Mono', monospace; font-size: 0.78rem;
}
.fpill { padding: 5px 8px; border-radius: 8px; font-weight: 800; text-align: center; }
.fp-green { background: rgba(16, 185, 129, 0.18); border: 1px solid #34D399; color: #A7F3D0; }
.fp-ind { background: rgba(129, 140, 248, 0.2); border: 1px solid #818CF8; color: #E0E7FF; }
.fp-cyan { background: rgba(34, 211, 238, 0.22); border: 1.5px solid #22D3EE; color: #FFFFFF; }

.kmat-wrap { display: flex; flex-direction: column; align-items: center; justify-content: center; }
.kmat-grid {
    display: grid; grid-template-columns: repeat(4, 52px); gap: 6px;
    padding: 8px 10px; border-left: 3px solid #A78BFA; border-right: 3px solid #A78BFA;
    border-radius: 9px; background: #050A14; font-family: 'JetBrains Mono', monospace;
}
.km-cell {
    background: #13203A; border: 1px solid rgba(148, 163, 184, 0.24); border-radius: 6px;
    padding: 7px 2px; text-align: center; font-size: 0.88rem; font-weight: 800; color: #94A3B8;
    cursor: pointer; transition: all 0.18s ease;
}
.km-cell.filled { color: #FFFFFF; background: #1E293B; border-color: rgba(167, 139, 250, 0.45); }
.km-cell.cur-cell {
    background: #22D3EE; color: #05101F; border-color: #FFFFFF;
    transform: scale(1.08); box-shadow: 0 0 14px rgba(34, 211, 238, 0.75);
}

.tbl-wrap { width: 100%; border-radius: 12px; border: 1px solid rgba(148, 163, 184, 0.24); background: #080E1B; overflow-x: auto; }
table { width: 100%; min-width: 560px; table-layout: fixed; border-collapse: collapse; font-family: 'JetBrains Mono', monospace; font-size: 0.78rem; }
th { background: #142340; color: #BAE6FD; padding: 7px 3px; font-weight: 800; border-bottom: 1.5px solid rgba(56, 189, 248, 0.25); }
td { padding: 5px 3px; text-align: center; color: #E2E8F0; border-bottom: 1px solid rgba(148, 163, 184, 0.1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
tbody tr { cursor: pointer; }
tbody tr:hover td { background: rgba(56, 189, 248, 0.12); }
tr.active-row td {
    background: rgba(34, 211, 238, 0.22) !important; color: #FFFFFF !important; font-weight: 800;
    border-top: 1.5px solid #22D3EE; border-bottom: 1.5px solid #22D3EE;
}
</style>
</head>
<body>
<div class="studio" id="studioRoot">
  <div class="toolbar">
    <div class="title-grp">
      <h3>⚡ 128-Bit Filtreli LFSR — <span id="headBadge" style="color:#67E8F9;">K₁ · Byte 1/16</span></h3>
      <p>İlkel Polinom: x¹²⁸ + x²⁹ + x²⁷ + x² + 1 &nbsp;|&nbsp; Doğrusal Olmayan Filtre: <b>k = SBox(b_çıktı) ⊕ SBox(b_son)</b></p>
    </div>
    <div class="btn-grp">
      <button class="btn" id="btnPrev">◀ Önceki</button>
      <button class="btn btn-play" id="btnPlay">▶ Otomatik Oynat</button>
      <button class="btn" id="btnNext">Sonraki ▶</button>
      <button class="btn" id="btnSpeed">Hız: 1×</button>
    </div>
  </div>

  <div class="ktabs" id="ktabs"></div>

  <div class="visual-grid">
    <div class="box">
      <div class="box-lbl">128-Bit LFSR Yazmacı (16 Byte: B₁..B₁₆) & Doğrusal Olmayan S-Box Filtresi</div>
      <div class="reg16" id="reg16"></div>
      <div class="filter-flow" id="filterFlow"></div>
    </div>
    <div class="box kmat-wrap">
      <div class="box-lbl" id="kmatLbl">Tur 1 Anahtarı K₁ (4×4 Byte)</div>
      <div class="kmat-grid" id="kmatGrid"></div>
      <div style="font-size:0.74rem;color:#94A3B8;margin-top:7px;">Hücreye tıklayarak o byte'ın hesabını seçebilirsin</div>
    </div>
  </div>

  <div class="tbl-wrap">
    <table>
      <colgroup>
        <col style="width:9%;" />
        <col style="width:19%;" />
        <col style="width:14%;" />
        <col style="width:14%;" />
        <col style="width:14%;" />
        <col style="width:14%;" />
        <col style="width:16%;" />
      </colgroup>
      <thead>
        <tr>
          <th>Hücre</th>
          <th>8 Çıktı Biti</th>
          <th style="color:#6EE7B7;">b_çıktı</th>
          <th style="color:#6EE7B7;">SBox(b_ç)</th>
          <th style="color:#C7D2FE;">b_son (B₁₆)</th>
          <th style="color:#C7D2FE;">SBox(b_s)</th>
          <th style="color:#67E8F9;">Anahtar k</th>
        </tr>
      </thead>
      <tbody id="tblBody"></tbody>
    </table>
  </div>
</div>

<script>
const PAYLOAD = __DATA_JSON__;
const KEYS = PAYLOAD.keys;
let kIdx = 0;
let bIdx = 0;
let timer = null;
let fast = false;

function syncHeight() {
  try {
    const frame = window.frameElement;
    if (!frame) return;
    const root = document.getElementById("studioRoot");
    const h = Math.ceil(root ? root.getBoundingClientRect().height : document.body.scrollHeight) + 18;
    frame.style.height = h + "px";
    frame.style.minHeight = h + "px";
    frame.setAttribute("height", String(h));
    let p = frame.parentElement;
    for (let i = 0; i < 4 && p; i++) {
      p.style.height = "auto";
      p.style.overflow = "visible";
      if (p.dataset && p.dataset.testid === "stElementContainer") {
        p.style.minHeight = h + "px";
        break;
      }
      p = p.parentElement;
    }
  } catch (e) {}
}

function hx(n) { return n.toString(16).toUpperCase().padStart(2, "0"); }

function selectKey(idx) { stopPlay(); kIdx = idx; bIdx = 0; render(); }
function selectByte(idx) { stopPlay(); bIdx = idx; render(); }

function render() {
  const kObj = KEYS[kIdx];
  const rec = kObj.bytes[bIdx];
  const kName = kObj.is_final ? `K${kObj.round} (Son)` : `K${kObj.round}`;
  const rPos = Math.floor(bIdx / 4), cPos = bIdx % 4;

  document.getElementById("headBadge").textContent = `${kName} · Hücre (${rPos},${cPos}) — Byte ${bIdx + 1}/16`;

  let tHtml = "";
  KEYS.forEach((ko, idx) => {
    const lbl = ko.is_final ? `K${ko.round} (Son)` : `K${ko.round}`;
    tHtml += `<button class="ktab ${idx === kIdx ? 'active' : ''}" onclick="selectKey(${idx})">${lbl}</button>`;
  });
  document.getElementById("ktabs").innerHTML = tHtml;

  const stHex = rec.sonraki_durum;
  let rHtml = "";
  for (let i = 0; i < 16; i++) {
    const byteHex = stHex.slice(i * 2, i * 2 + 2);
    let cls = "rcell";
    if (i === 0 || i === 3) cls += " tap";
    else if (i === 15) cls += " sag";
    rHtml += `<div class="${cls}"><span class="r-idx">B${i + 1}</span><span class="r-val">${byteHex}</span></div>`;
  }
  document.getElementById("reg16").innerHTML = rHtml;

  document.getElementById("filterFlow").innerHTML = `
    <span class="fpill fp-green">SBox(${hx(rec.ham_byte)}) = ${hx(rec.sbox_ham)}</span>
    <span style="font-size:1.15rem;color:#67E8F9;font-weight:800;">⊕</span>
    <span class="fpill fp-ind">SBox(B₁₆:${hx(rec.sag_byte)}) = ${hx(rec.sbox_sag)}</span>
    <span style="font-size:1.15rem;color:#67E8F9;font-weight:800;">=</span>
    <span class="fpill fp-cyan">${kName}[${rPos},${cPos}] = 0x${hx(rec.anahtar_byte)} (${rec.anahtar_byte})</span>
  `;

  document.getElementById("kmatLbl").textContent = `${kName} Anahtar Matrisi (4×4 Byte · Hex)`;
  let mHtml = "";
  for (let i = 0; i < 16; i++) {
    const val = kObj.bytes[i].anahtar_byte;
    let cls = "km-cell";
    if (i === bIdx) cls += " cur-cell";
    else if (i < bIdx) cls += " filled";
    mHtml += `<div class="${cls}" onclick="selectByte(${i})">${hx(val)}</div>`;
  }
  document.getElementById("kmatGrid").innerHTML = mHtml;

  const tbody = document.getElementById("tblBody");
  tbody.innerHTML = "";
  kObj.bytes.forEach((b, i) => {
    const tr = document.createElement("tr");
    if (i === bIdx) tr.className = "active-row";
    tr.onclick = () => selectByte(i);
    tr.innerHTML = `
      <td style="color:#93C5FD;font-weight:800;">(${Math.floor(i / 4)},${i % 4})</td>
      <td>${b.ham_bitler}</td>
      <td style="color:#6EE7B7;">0x${hx(b.ham_byte)}</td>
      <td style="color:#6EE7B7;font-weight:800;">0x${hx(b.sbox_ham)}</td>
      <td style="color:#C7D2FE;">0x${hx(b.sag_byte)}</td>
      <td style="color:#C7D2FE;font-weight:800;">0x${hx(b.sbox_sag)}</td>
      <td style="color:#67E8F9;font-weight:800;">0x${hx(b.anahtar_byte)} (${b.anahtar_byte})</td>
    `;
    tbody.appendChild(tr);
  });

  requestAnimationFrame(syncHeight);
}

function stepForward() { bIdx++; if (bIdx >= 16) { bIdx = 0; kIdx = (kIdx + 1) % KEYS.length; } render(); }
function stepBackward() { bIdx--; if (bIdx < 0) { kIdx = (kIdx - 1 + KEYS.length) % KEYS.length; bIdx = 15; } render(); }
function stopPlay() {
  if (timer) { clearInterval(timer); timer = null; }
  const btn = document.getElementById("btnPlay");
  btn.textContent = "▶ Otomatik Oynat";
  btn.classList.remove("playing");
}
function startPlay() {
  stopPlay();
  const btn = document.getElementById("btnPlay");
  btn.textContent = "⏸ Duraklat";
  btn.classList.add("playing");
  timer = setInterval(stepForward, fast ? 380 : 820);
}

document.getElementById("btnPlay").onclick = () => { if (timer) stopPlay(); else startPlay(); };
document.getElementById("btnNext").onclick = () => { stopPlay(); stepForward(); };
document.getElementById("btnPrev").onclick = () => { stopPlay(); stepBackward(); };
document.getElementById("btnSpeed").onclick = () => {
  fast = !fast;
  document.getElementById("btnSpeed").textContent = fast ? "Hız: 2×" : "Hız: 1×";
  if (timer) startPlay();
};

if (typeof ResizeObserver !== "undefined") {
  new ResizeObserver(syncHeight).observe(document.getElementById("studioRoot"));
}
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(syncHeight);
}
window.addEventListener("load", syncHeight);
window.addEventListener("resize", syncHeight);

render();
setTimeout(syncHeight, 120);
</script>
</body>
</html>"""

    components.html(template.replace("__DATA_JSON__", payload_json), height=960, scrolling=False)


def render_unified_journey_board(
    yon: str,
    b_iz: Dict[str, Any],
    sifreleyici: KMH128,
    bicim: str,
    cozulen_metin: str = "",
    dogrulandi: bool = False,
) -> None:
    """
    10-12 turluk 128-bit (4x4) şifreleme / şifre çözme panosu.
    Masaüstü ve telefonda üst üste binme olmadan otomatik yükseklikle çalışır;
    şifre çözme doğrulama kutusu yalnızca en son adımda (CBC Tersi) görünür.
    """
    blok_no = int(b_iz["blok_no"])
    tur_sayisi = sifreleyici.tur_sayisi
    onc_cbc_ad = "IV (16-Byte)" if blok_no == 1 else f"Önceki C{blok_no - 1}"

    stages: List[Dict[str, Any]] = []

    if yon == "enc":
        s_iz = b_iz["sifreleme_izi"]

        stages.append({
            "tab": "CBC",
            "type": "single",
            "color": "#38BDF8",
            "title": f"CBC Zincirleme — P{blok_no} ⊕ {onc_cbc_ad}",
            "desc": "Açık blok turlara girmeden önce başlangıç vektörü IV (veya bir önceki şifreli blok) ile bit bazında XOR'lanır.",
            "op_label": f"⊕ {onc_cbc_ad}",
            "op_sub": "CBC XOR",
            "in_mat": b_iz["acik_matris"],
            "in_title": f"Açık Blok P{blok_no}",
            "in_src": "Metinden Geldi",
            "key_mat": b_iz["cbc_onceki"],
            "key_title": onc_cbc_ad,
            "key_src": "CBC Zincirleme",
            "out_mat": s_iz["giris"],
            "out_title": "Tur 1 Girişi",
            "out_dst": "Tur 1'e Aktarılır ➜",
        })

        for tv in s_iz["turlar"]:
            tn = int(tv["tur"])
            giris_src = "CBC'den Geldi" if tn == 1 else f"Tur {tn - 1}'den Geldi"
            next_dst = "Son Beyazlatma'ya ➜" if tn == tur_sayisi else f"Tur {tn + 1}'e Aktarılır ➜"
            sbox_m = tv["sbox_sonrasi"]
            gf_terms = [
                {"a": sifreleyici.A[0][k], "s": sbox_m[k][0], "prod": gf_mul(sifreleyici.A[0][k], sbox_m[k][0])}
                for k in range(4)
            ]
            stages.append({
                "tab": f"Tur {tn}",
                "type": "round_enc",
                "round": tn,
                "color": "#22D3EE",
                "giris_src": giris_src,
                "next_dst": next_dst,
                "in_mat": tv["giris"],
                "K_mat": tv["K"],
                "xor_mat": tv["xor_sonrasi"],
                "sbox_mat": sbox_m,
                "A_mat": sifreleyici.A,
                "hill_ham": tv["hill_ham"],
                "hill_mat": tv["hill_sonrasi"],
                "gf_terms": gf_terms,
            })

        stages.append({
            "tab": f"Son K{tur_sayisi + 1}",
            "type": "single",
            "color": "#22D3EE",
            "title": f"Son Beyazlatma — Tur {tur_sayisi} Çıktısı ⊕ K{tur_sayisi + 1}",
            "desc": "Son turun ardından son LFSR anahtarı K_{R+1} ile XOR uygulanarak nihai 128-bit şifreli blok C elde edilir.",
            "op_label": f"⊕ K{tur_sayisi + 1}",
            "op_sub": "Son Beyazlatma",
            "in_mat": s_iz["turlar"][-1]["hill_sonrasi"],
            "in_title": f"Tur {tur_sayisi} Çıktısı",
            "in_src": f"Tur {tur_sayisi}'den Geldi",
            "key_mat": s_iz["son_anahtar"],
            "key_title": f"Anahtar K{tur_sayisi + 1}",
            "key_src": "128-Bit LFSR'den",
            "out_mat": s_iz["cikti"],
            "out_title": f"Şifreli Blok C{blok_no}",
            "out_dst": f"TAMAMLANDI ✓ Hex: {b_iz['sifreli_blok'].hex().upper()}",
        })

    else:
        c_iz = b_iz["cozme_izi"]

        stages.append({
            "tab": f"Son K{tur_sayisi + 1}",
            "type": "single",
            "color": "#22D3EE",
            "title": f"Başlangıç: Son Beyazlatmanın Geri Alınması — C{blok_no} ⊕ K{tur_sayisi + 1}",
            "desc": "Şifre çözme sondan başa işler; ilk olarak şifrelemenin sonundaki K_{R+1} XOR işlemi geri alınır.",
            "op_label": f"⊕ K{tur_sayisi + 1}",
            "op_sub": "Son XOR Tersi",
            "in_mat": c_iz["giris"],
            "in_title": f"Şifreli Blok C{blok_no}",
            "in_src": "Şifrelemeden Geldi",
            "key_mat": c_iz["son_anahtar"],
            "key_title": f"Anahtar K{tur_sayisi + 1}",
            "key_src": "128-Bit LFSR'den",
            "out_mat": c_iz["son_xor_tersi"],
            "out_title": f"Ters Tur {tur_sayisi} Girişi",
            "out_dst": f"Ters Tur {tur_sayisi}'e Aktarılır ➜",
        })

        for idx_t, tv in enumerate(c_iz["turlar"]):
            tn = int(tv["tur"])
            giris_src = f"K{tur_sayisi + 1} XOR'dan" if idx_t == 0 else f"Ters Tur {tn + 1}'den"
            next_dst = "CBC Tersi'ne Aktarılır ➜" if tn == 1 else f"Ters Tur {tn - 1}'e Aktarılır ➜"
            tr_m = tv["transpoz_sonrasi"]
            gf_terms = [
                {"a": sifreleyici.A_ters[0][k], "s": tr_m[k][0], "prod": gf_mul(sifreleyici.A_ters[0][k], tr_m[k][0])}
                for k in range(4)
            ]
            stages.append({
                "tab": f"Ters {tn}",
                "type": "round_dec",
                "round": tn,
                "color": "#34D399",
                "giris_src": giris_src,
                "next_dst": next_dst,
                "in_mat": tv["giris"],
                "trans_mat": tr_m,
                "Ai_mat": sifreleyici.A_ters,
                "hill_ters_mat": tv["hill_ters_sonrasi"],
                "sbox_ters_mat": tv["sbox_ters_sonrasi"],
                "K_mat": tv["K"],
                "xor_ters_mat": tv["xor_ters_sonrasi"],
                "gf_terms": gf_terms,
            })

        stages.append({
            "tab": "CBC Tersi",
            "type": "single",
            "color": "#34D399",
            "title": f"Bitiş: CBC Geri Alma — Blok Çıktısı ⊕ {onc_cbc_ad}",
            "desc": "Şifrelemenin en başındaki CBC XOR'u aynı IV (veya önceki şifreli blok) ile kaldırılır ve orijinal açık blok geri elde edilir.",
            "op_label": f"⊕ {onc_cbc_ad}",
            "op_sub": "CBC Tersi",
            "in_mat": c_iz["cikti"],
            "in_title": "Ters Tur 1 Çıktısı",
            "in_src": "Ters Tur 1'den Geldi",
            "key_mat": b_iz["cbc_onceki"],
            "key_title": onc_cbc_ad,
            "key_src": "CBC Zincirleme",
            "out_mat": b_iz["geri_matris"],
            "out_title": f"Çözülen Blok P{blok_no}'",
            "out_dst": "ORİJİNAL BLOK BİREBİR KURTARILDI ✓",
        })

    payload_json = json.dumps(
        {
            "yon": yon,
            "blok_no": blok_no,
            "bicim": bicim,
            "stages": stages,
            "verified_ok": dogrulandi,
            "plain_text": html.escape(cozulen_metin),
        },
        ensure_ascii=False,
    )

    board_template = r"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1.0"/>
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@500;600;700;800&family=JetBrains+Mono:wght@600;700;800&display=swap');
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body {
    width: 100%;
    background: transparent;
    color: #F8FAFC;
    font-family: 'Plus Jakarta Sans', sans-serif;
    overflow: hidden;
    padding: 2px;
}
.board {
    width: 100%;
    background: linear-gradient(160deg, #0D172B 0%, #08101F 100%);
    border: 1px solid rgba(56, 189, 248, 0.34);
    border-radius: 18px;
    padding: 15px 16px;
    box-shadow: 0 14px 32px rgba(0, 0, 0, 0.38);
}
.topbar {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 10px; padding-bottom: 10px; margin-bottom: 10px;
    border-bottom: 1px solid rgba(148, 163, 184, 0.2);
}
.topbar h3 { font-size: 1.05rem; font-weight: 800; color: #FFFFFF; }
.topbar p { font-size: 0.82rem; color: #CBD5E1; margin-top: 2px; }
.ctrl-grp { display: flex; flex-wrap: wrap; gap: 6px; }
.btn {
    border: 1px solid rgba(148, 163, 184, 0.35);
    background: linear-gradient(145deg, #172542, #101A30);
    color: #F8FAFC; font-family: 'Plus Jakarta Sans', sans-serif;
    font-size: 0.82rem; font-weight: 700; padding: 7px 12px;
    border-radius: 10px; cursor: pointer; transition: all 0.18s ease;
}
.btn:hover { transform: translateY(-2px); border-color: #38BDF8; }
.btn-play {
    background: linear-gradient(135deg, #0891B2, #2563EB, #4F46E5);
    border-color: rgba(103, 232, 249, 0.65); min-width: 138px;
}
.btn-play.playing { background: linear-gradient(135deg, #D97706, #EA580C); border-color: #FDE68A; }

.stage-tabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 11px; }
.stab {
    border: 1px solid rgba(148, 163, 184, 0.32);
    background: #111C33; color: #CBD5E1;
    font-family: 'JetBrains Mono', monospace; font-size: 0.76rem; font-weight: 800;
    padding: 5px 10px; border-radius: 9px; cursor: pointer; transition: all 0.18s ease;
}
.stab:hover { border-color: #38BDF8; color: #FFFFFF; }
.stab.active {
    background: linear-gradient(135deg, #0891B2, #4F46E5);
    border-color: #67E8F9; color: #FFFFFF;
}

.legend {
    display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
    background: rgba(6, 11, 22, 0.72); border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 11px; padding: 7px 12px; margin-bottom: 12px;
    font-size: 0.79rem; font-weight: 600; color: #E2E8F0;
}
.leg-item { display: inline-flex; align-items: center; gap: 5px; }
.leg-dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; }

.chain-card {
    background: rgba(7, 13, 26, 0.85);
    border: 1px solid rgba(148, 163, 184, 0.24);
    border-left: 5px solid var(--sc, #22D3EE);
    border-radius: 14px; padding: 12px 12px; margin-bottom: 13px;
}
.chain-grid {
    display: grid;
    grid-template-columns:
        minmax(0, 1.2fr) 12px minmax(0, 0.78fr) 12px
        minmax(0, 1.2fr) 12px minmax(0, 0.78fr) 12px
        minmax(0, 1.2fr) 12px minmax(0, 0.78fr) 12px
        minmax(0, 1.2fr);
    align-items: center; gap: 3px; width: 100%;
}
.single-chain { display: flex; flex-wrap: wrap; align-items: center; justify-content: center; gap: 12px; }
@media (max-width: 900px) {
    .chain-grid { display: flex; flex-wrap: wrap; justify-content: center; gap: 8px; }
    .chain-grid .mnode { min-width: 126px; flex: 1 1 126px; max-width: 170px; }
    .chain-grid .op-btn { width: auto; min-width: 96px; padding: 8px 10px; }
}

.mnode {
    min-width: 0;
    background: linear-gradient(160deg, #13203A 0%, #0C1527 100%);
    border: 1.5px solid rgba(148, 163, 184, 0.3); border-top: 3px solid var(--nc, #38BDF8);
    border-radius: 10px; padding: 6px 5px; text-align: center; transition: all 0.2s ease;
}
.single-chain .mnode { min-width: 146px; padding: 8px 8px; }
.mnode.lit { border-color: #FFFFFF; box-shadow: 0 0 14px rgba(56, 189, 248, 0.45); transform: translateY(-2px); }
.mn-lbl { font-size: 0.72rem; font-weight: 800; color: #FFFFFF; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.mn-src { font-size: 0.63rem; font-weight: 700; color: #94A3B8; margin-bottom: 5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.m4-mini {
    display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 2px;
    padding: 3px; background: #060C18; border-radius: 6px;
    font-family: 'JetBrains Mono', monospace; font-size: 0.66rem; font-weight: 800; color: #E2E8F0;
}
.m4-mini span { background: #17233B; border-radius: 3px; padding: 2px 0; }
.m4-mini span.hi00 { background: rgba(34, 211, 238, 0.28); color: #A5F3FC; }

.arr { color: #38BDF8; font-size: 0.85rem; font-weight: 800; text-align: center; }

.op-btn {
    min-width: 0; width: 100%;
    background: rgba(15, 23, 42, 0.96); border: 1.8px solid var(--oc, #A78BFA);
    border-radius: 10px; padding: 8px 4px; text-align: center;
    cursor: pointer; transition: all 0.2s ease; color: #FFFFFF; font-family: 'Plus Jakarta Sans', sans-serif;
}
.single-chain .op-btn { width: auto; min-width: 138px; padding: 10px 14px; }
.op-btn:hover { transform: translateY(-2px); background: #1E293B; }
.op-btn.active { background: var(--oc, #A78BFA); color: #05101F; transform: scale(1.03); box-shadow: 0 0 16px rgba(255, 255, 255, 0.35); }
.op-t { font-size: 0.75rem; font-weight: 800; display: block; }
.op-s { font-size: 0.64rem; font-weight: 700; opacity: 0.9; display: block; margin-top: 2px; }

.detail-panel {
    background: linear-gradient(155deg, #101C34 0%, #091224 100%);
    border: 1.8px solid var(--dc, #22D3EE); border-radius: 15px; padding: 14px 16px;
}
.det-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 7px; }
.det-badge {
    display: inline-block; background: var(--dc, #22D3EE); color: #05101F;
    font-family: 'JetBrains Mono', monospace; font-size: 0.76rem; font-weight: 800;
    padding: 3px 9px; border-radius: 7px; margin-right: 8px;
}
.det-title { font-size: 1.02rem; font-weight: 800; color: #FFFFFF; }
.det-desc { font-size: 0.85rem; color: #CBD5E1; margin-bottom: 12px; line-height: 1.5; }

.det-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 12px; }
.det-box { background: rgba(6, 11, 22, 0.78); border: 1px solid rgba(148, 163, 184, 0.22); border-radius: 12px; padding: 11px 12px; min-width: 0; }
.det-lbl { font-size: 0.72rem; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; color: #93C5FD; margin-bottom: 9px; }

.pair { display: flex; align-items: center; justify-content: center; gap: 8px; flex-wrap: wrap; }
.dcard {
    background: #121E36; border: 1px solid rgba(148, 163, 184, 0.28); border-top: 3px solid var(--mc, #38BDF8);
    border-radius: 10px; padding: 7px 8px; text-align: center;
}
.dc-src { font-size: 0.64rem; font-weight: 800; color: var(--mc, #38BDF8); }
.dc-name { font-size: 0.76rem; font-weight: 800; color: #FFFFFF; margin-bottom: 5px; }
.m4-det {
    display: grid; grid-template-columns: repeat(4, 30px); gap: 3px;
    padding: 4px 6px; border-left: 2.5px solid var(--mc, #38BDF8); border-right: 2.5px solid var(--mc, #38BDF8);
    border-radius: 6px; background: #060C18; font-family: 'JetBrains Mono', monospace; font-size: 0.75rem; font-weight: 800;
}
.m4-det span { background: #1E293B; color: #FFFFFF; padding: 3px 0; border-radius: 4px; }
.m4-det span.hi { background: #22D3EE; color: #05101F; }
.sym { font-size: 1.3rem; font-weight: 800; color: #67E8F9; font-family: 'JetBrains Mono', monospace; }

.math-line {
    background: rgba(15, 23, 42, 0.92); border-left: 3.5px solid var(--dc, #22D3EE);
    border-radius: 0 9px 9px 0; padding: 8px 10px; margin-bottom: 7px;
    font-family: 'JetBrains Mono', monospace; font-size: 0.79rem; line-height: 1.55; color: #F1F5F9;
    word-break: break-word;
}
.hi-in { color: #7DD3FC; font-weight: 800; }
.hi-key { color: #FDE68A; font-weight: 800; }
.hi-out { color: #6EE7B7; font-weight: 800; }
.dst-note { margin-top: 9px; font-size: 0.79rem; font-weight: 700; color: #A7F3D0; text-align: center; word-break: break-all; }

/* Yalnızca şifre çözme tamamlandığında görünen doğrulama şeridi */
.final-ok-banner {
    margin-top: 13px;
    background: linear-gradient(95deg, rgba(16, 185, 129, 0.22), rgba(6, 78, 59, 0.45));
    border: 1.5px solid #34D399;
    border-radius: 12px;
    padding: 12px 16px;
    color: #ECFDF5;
    font-size: 0.92rem;
    font-weight: 600;
    line-height: 1.55;
    box-shadow: 0 6px 20px rgba(16, 185, 129, 0.18);
}
.final-ok-banner b { color: #FFFFFF; font-weight: 800; }
</style>
</head>
<body>
<div class="board" id="boardRoot">
  <div class="topbar">
    <div>
      <h3 id="boardTitle"></h3>
      <p>Üstten tur seç, işlem kutusuna tıkla veya <b>▶ Sırayla Anlat</b> ile 128-bit (4×4) bloğun tüm yolculuğunu canlı izle.</p>
    </div>
    <div class="ctrl-grp">
      <button class="btn" id="bPrev">◀ Önceki</button>
      <button class="btn btn-play" id="bPlay">▶ Sırayla Anlat</button>
      <button class="btn" id="bNext">Sonraki ▶</button>
    </div>
  </div>

  <div class="stage-tabs" id="stageTabs"></div>

  <div class="legend">
    <span style="color:#94A3B8;font-weight:800;">RENK REHBERİ:</span>
    <span class="leg-item"><span class="leg-dot" style="background:#38BDF8;"></span>Veri (4×4 Blok)</span>
    <span class="leg-item"><span class="leg-dot" style="background:#A78BFA;"></span>128-Bit Filtreli LFSR (Kᵣ)</span>
    <span class="leg-item"><span class="leg-dot" style="background:#34D399;"></span>AES S-Kutusu</span>
    <span class="leg-item"><span class="leg-dot" style="background:#FB7185;"></span>GF(2⁸) 4×4 Hill + Transpoz</span>
  </div>

  <div class="chain-card" id="chainCard"></div>
  <div class="detail-panel" id="detailPanel"></div>
  <div id="finalBannerSlot"></div>
</div>

<script>
const DATA = __PAYLOAD_JSON__;
const STAGES = DATA.stages;
let sIdx = 0;
let subIdx = 0;
let playTimer = null;

function syncHeight() {
  try {
    const frame = window.frameElement;
    if (!frame) return;
    const root = document.getElementById("boardRoot");
    const h = Math.ceil(root ? root.getBoundingClientRect().height : document.body.scrollHeight) + 18;
    frame.style.height = h + "px";
    frame.style.minHeight = h + "px";
    frame.setAttribute("height", String(h));
    let p = frame.parentElement;
    for (let i = 0; i < 4 && p; i++) {
      p.style.height = "auto";
      p.style.overflow = "visible";
      if (p.dataset && p.dataset.testid === "stElementContainer") {
        p.style.minHeight = h + "px";
        break;
      }
      p = p.parentElement;
    }
  } catch (e) {}
}

function hx(n) { return n.toString(16).toUpperCase().padStart(2, "0"); }
function fmt(n) { return DATA.bicim === "hex" ? hx(n) : String(n); }
function bin8(n) { return n.toString(2).padStart(8, "0"); }

function miniMatHtml(M, hi00) {
  let s = "";
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const cls = (hi00 && r === 0 && c === 0) ? ' class="hi00"' : '';
      s += `<span${cls}>${hx(M[r][c])}</span>`;
    }
  }
  return `<div class="m4-mini">${s}</div>`;
}

function detMatCard(title, src, M, color, hiCoords) {
  const hiSet = new Set((hiCoords || []).map(p => `${p[0]},${p[1]}`));
  let cells = "";
  for (let r = 0; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const cls = hiSet.has(`${r},${c}`) ? ' class="hi"' : '';
      cells += `<span${cls}>${fmt(M[r][c])}</span>`;
    }
  }
  return `
    <div class="dcard" style="--mc:${color};">
      <div class="dc-src">${src}</div>
      <div class="dc-name">${title}</div>
      <div class="m4-det">${cells}</div>
    </div>
  `;
}

function nodeBox(lbl, src, M, color, lit) {
  return `
    <div class="mnode ${lit ? 'lit' : ''}" style="--nc:${color};">
      <div class="mn-lbl" title="${lbl}">${lbl}</div>
      <div class="mn-src" title="${src}">${src}</div>
      ${miniMatHtml(M, lit)}
    </div>
  `;
}

function selectStage(idx) { stopPlay(); sIdx = idx; subIdx = 0; renderAll(); }
function selectSub(idx) { stopPlay(); subIdx = idx; renderAll(); }

function renderAll() {
  const st = STAGES[sIdx];
  const baslik = DATA.yon === "enc"
    ? `🔒 Blok ${DATA.blok_no} (128-Bit) — Şifreleme Yolculuğu`
    : `🔓 Blok ${DATA.blok_no} (128-Bit) — Şifre Çözme Yolculuğu`;
  document.getElementById("boardTitle").textContent = baslik;

  let tabs = "";
  STAGES.forEach((x, idx) => {
    tabs += `<button class="stab ${idx === sIdx ? 'active' : ''}" onclick="selectStage(${idx})">${x.tab}</button>`;
  });
  document.getElementById("stageTabs").innerHTML = tabs;

  const chainCard = document.getElementById("chainCard");
  chainCard.style.setProperty("--sc", st.color);
  const det = document.getElementById("detailPanel");

  if (st.type === "single") {
    chainCard.innerHTML = `
      <div class="single-chain">
        ${nodeBox(st.in_title, st.in_src, st.in_mat, "#38BDF8", true)}
        <span class="arr">➜</span>
        <button class="op-btn active" style="--oc:${st.color};">
          <span class="op-t">${st.op_label}</span>
          <span class="op-s">${st.op_sub}</span>
        </button>
        <span class="arr">➜</span>
        ${nodeBox(st.out_title, "Sonuç", st.out_mat, st.color, true)}
      </div>
    `;

    const a = st.in_mat[0][0], b = st.key_mat[0][0], res = st.out_mat[0][0];
    det.style.setProperty("--dc", st.color);
    det.innerHTML = `
      <div class="det-head">
        <div><span class="det-badge">${st.tab}</span><span class="det-title">${st.title}</span></div>
      </div>
      <div class="det-desc">${st.desc}</div>
      <div class="det-grid">
        <div class="det-box">
          <div class="det-lbl">1. Ne Girdi? (Kaynaklar)</div>
          <div class="pair">
            ${detMatCard(st.in_title, st.in_src, st.in_mat, "#38BDF8", [[0,0]])}
            <span class="sym">⊕</span>
            ${detMatCard(st.key_title, st.key_src, st.key_mat, st.color, [[0,0]])}
          </div>
        </div>
        <div class="det-box">
          <div class="det-lbl">2. Örnek Hücre (0,0) Açık Hesabı</div>
          <div class="math-line">
            <b>(0,0) XOR:</b> <span class="hi-in">0x${hx(a)} (${a})</span> ⊕ <span class="hi-key">0x${hx(b)} (${b})</span> = <span class="hi-out">0x${hx(res)} (${res})</span><br/>
            <span style="color:#94A3B8;font-size:0.75rem;">İkilik: ${bin8(a)} ⊕ ${bin8(b)} = <b>${bin8(res)}</b></span>
          </div>
          <div class="math-line" style="font-size:0.76rem;color:#CBD5E1;">
            Aynı XOR işlemi 4×4 matrisin diğer 15 hücresi için paralel uygulanır.
          </div>
        </div>
        <div class="det-box">
          <div class="det-lbl">3. Ne Çıktı?</div>
          <div class="pair">${detMatCard(st.out_title, "Adım Sonucu", st.out_mat, "#34D399", [[0,0]])}</div>
          <div class="dst-note">${st.out_dst}</div>
        </div>
      </div>
    `;
  } else if (st.type === "round_enc") {
    const ops = [
      { t: `1. ⊕ K${st.round}`, s: "LFSR", c: "#A78BFA" },
      { t: "2. S-Box", s: "AES", c: "#34D399" },
      { t: "3. (A·S)ᵀ", s: "GF(2⁸)", c: "#FB7185" },
    ];
    chainCard.innerHTML = `
      <div class="chain-grid">
        ${nodeBox(`Tur ${st.round} Giriş`, st.giris_src, st.in_mat, "#38BDF8", subIdx === 0)}
        <span class="arr">➜</span>
        <button class="op-btn ${subIdx === 0 ? 'active' : ''}" style="--oc:${ops[0].c};" onclick="selectSub(0)">
          <span class="op-t">${ops[0].t}</span><span class="op-s">${ops[0].s}</span>
        </button>
        <span class="arr">➜</span>
        ${nodeBox("XOR Sonrası", "Adım 1", st.xor_mat, "#A78BFA", subIdx === 0 || subIdx === 1)}
        <span class="arr">➜</span>
        <button class="op-btn ${subIdx === 1 ? 'active' : ''}" style="--oc:${ops[1].c};" onclick="selectSub(1)">
          <span class="op-t">${ops[1].t}</span><span class="op-s">${ops[1].s}</span>
        </button>
        <span class="arr">➜</span>
        ${nodeBox("S-Box Sonrası", "Adım 2", st.sbox_mat, "#34D399", subIdx === 1 || subIdx === 2)}
        <span class="arr">➜</span>
        <button class="op-btn ${subIdx === 2 ? 'active' : ''}" style="--oc:${ops[2].c};" onclick="selectSub(2)">
          <span class="op-t">${ops[2].t}</span><span class="op-s">${ops[2].s}</span>
        </button>
        <span class="arr">➜</span>
        ${nodeBox(`Tur ${st.round} Çıktı`, st.next_dst, st.hill_mat, "#FB7185", subIdx === 2)}
      </div>
    `;

    const c = ops[subIdx].c;
    det.style.setProperty("--dc", c);

    if (subIdx === 0) {
      const a = st.in_mat[0][0], k = st.K_mat[0][0], res = st.xor_mat[0][0];
      det.innerHTML = `
        <div class="det-head">
          <div><span class="det-badge">TUR ${st.round} · ADIM 1/3</span><span class="det-title">128-Bit Filtreli LFSR Anahtarı K${st.round} ile XOR</span></div>
        </div>
        <div class="det-desc">Durum matrisinin her hücresi, 128-bit doğrusal olmayan filtreli LFSR'den üretilen K${st.round} matrisi ile XOR'lanır.</div>
        <div class="det-grid">
          <div class="det-box"><div class="det-lbl">1. Ne Girdi?</div><div class="pair">
            ${detMatCard(`Tur ${st.round} Giriş`, st.giris_src, st.in_mat, "#38BDF8", [[0,0]])}
            <span class="sym">⊕</span>
            ${detMatCard(`Anahtar K${st.round}`, "LFSR'den", st.K_mat, "#A78BFA", [[0,0]])}
          </div></div>
          <div class="det-box"><div class="det-lbl">2. Hücre (0,0) Açık Hesabı</div>
            <div class="math-line"><b>(0,0):</b> <span class="hi-in">0x${hx(a)} (${a})</span> ⊕ <span class="hi-key">0x${hx(k)} (${k})</span> = <span class="hi-out">0x${hx(res)} (${res})</span><br/>
            <span style="color:#94A3B8;font-size:0.75rem;">İkilik: ${bin8(a)} ⊕ ${bin8(k)} = <b>${bin8(res)}</b></span></div>
          </div>
          <div class="det-box"><div class="det-lbl">3. Ne Çıktı?</div><div class="pair">
            ${detMatCard("XOR Çıktısı", "Adım 2'ye Gider", st.xor_mat, "#34D399", [[0,0]])}
          </div></div>
        </div>
      `;
    } else if (subIdx === 1) {
      const a = st.xor_mat[0][0], res = st.sbox_mat[0][0], h = hx(a);
      det.innerHTML = `
        <div class="det-head">
          <div><span class="det-badge">TUR ${st.round} · ADIM 2/3</span><span class="det-title">AES S-Kutusu (Doğrusal Olmayan Karıştırma)</span></div>
        </div>
        <div class="det-desc">Her 16 byte standart AES S-Kutusundan geçirilerek doğrusal ve diferansiyel kriptoanalize karşı karıştırma (confusion) sağlanır.</div>
        <div class="det-grid">
          <div class="det-box"><div class="det-lbl">1. Ne Girdi?</div><div class="pair">
            ${detMatCard("XOR Çıktısı", "Adım 1'den", st.xor_mat, "#A78BFA", [[0,0]])}
          </div></div>
          <div class="det-box"><div class="det-lbl">2. Hücre (0,0) Tablo Okuması</div>
            <div class="math-line">Girdi <span class="hi-in">0x${h} (${a})</span> → AES S-Kutusu Satır <span class="hi-key">${h[0]}</span>, Sütun <span class="hi-key">${h[1]}</span> → <span class="hi-out">0x${hx(res)} (${res})</span></div>
          </div>
          <div class="det-box"><div class="det-lbl">3. Ne Çıktı?</div><div class="pair">
            ${detMatCard("S-Box Çıktısı", "Adım 3'e Gider", st.sbox_mat, "#34D399", [[0,0]])}
          </div></div>
        </div>
      `;
    } else {
      const termsTxt = st.gf_terms.map(t => `(${hx(t.a)}⊗${hx(t.s)})`).join(" ⊕ ");
      const prodsTxt = st.gf_terms.map(t => `0x${hx(t.prod)}`).join(" ⊕ ");
      const res = st.hill_mat[0][0];
      det.innerHTML = `
        <div class="det-head">
          <div><span class="det-badge">TUR ${st.round} · ADIM 3/3</span><span class="det-title">GF(2⁸) 4×4 Hill Çarpımı + Transpoz: (A · S)ᵀ</span></div>
        </div>
        <div class="det-desc">Çarpım Z₂₅₆ yerine GF(2⁸) (mod x⁸+x⁴+x³+x+1) üzerinde yapılır; ardından transpoz alınarak sütunlardaki değişim satırlara yayılır.</div>
        <div class="det-grid">
          <div class="det-box"><div class="det-lbl">1. Ne Girdi?</div><div class="pair">
            ${detMatCard("Hill Matrisi A", "Sol Menü (GF2⁸)", st.A_mat, "#FB7185", [[0,0],[0,1],[0,2],[0,3]])}
            <span class="sym">⊗</span>
            ${detMatCard("S-Box Çıktısı S", "Adım 2'den", st.sbox_mat, "#34D399", [[0,0],[1,0],[2,0],[3,0]])}
          </div></div>
          <div class="det-box"><div class="det-lbl">2. (0,0) Hücresi GF(2⁸) Hesabı</div>
            <div class="math-line"><b>A[Satır 0] ⊗ S[Sütun 0]:</b><br/>${termsTxt}<br/>= ${prodsTxt} = <span class="hi-out">0x${hx(res)} (${res})</span></div>
            <div class="math-line" style="font-size:0.75rem;color:#CBD5E1;">Sonuç matrisinin transpozu alınarak (0,0) sabit kalır, sütunlar satır olur.</div>
          </div>
          <div class="det-box"><div class="det-lbl">3. Tur ${st.round} Çıktısı</div><div class="pair">
            ${detMatCard("(A·S)ᵀ Çıktısı", st.next_dst, st.hill_mat, "#22D3EE", [[0,0]])}
          </div></div>
        </div>
      `;
    }
  } else {
    const ops = [
      { t: "1. A⁻¹·Sᵀ", s: "Ters Hill", c: "#FB7185" },
      { t: "2. InvSBox", s: "Ters Tablo", c: "#34D399" },
      { t: `3. ⊕ K${st.round}`, s: "LFSR", c: "#A78BFA" },
    ];
    chainCard.innerHTML = `
      <div class="chain-grid">
        ${nodeBox(`Ters Tur ${st.round}`, st.giris_src, st.in_mat, "#22D3EE", subIdx === 0)}
        <span class="arr">➜</span>
        <button class="op-btn ${subIdx === 0 ? 'active' : ''}" style="--oc:${ops[0].c};" onclick="selectSub(0)">
          <span class="op-t">${ops[0].t}</span><span class="op-s">${ops[0].s}</span>
        </button>
        <span class="arr">➜</span>
        ${nodeBox("Ters Hill", "Ters Adım 1", st.hill_ters_mat, "#FB7185", subIdx === 0 || subIdx === 1)}
        <span class="arr">➜</span>
        <button class="op-btn ${subIdx === 1 ? 'active' : ''}" style="--oc:${ops[1].c};" onclick="selectSub(1)">
          <span class="op-t">${ops[1].t}</span><span class="op-s">${ops[1].s}</span>
        </button>
        <span class="arr">➜</span>
        ${nodeBox("Ters S-Box", "Ters Adım 2", st.sbox_ters_mat, "#34D399", subIdx === 1 || subIdx === 2)}
        <span class="arr">➜</span>
        <button class="op-btn ${subIdx === 2 ? 'active' : ''}" style="--oc:${ops[2].c};" onclick="selectSub(2)">
          <span class="op-t">${ops[2].t}</span><span class="op-s">${ops[2].s}</span>
        </button>
        <span class="arr">➜</span>
        ${nodeBox(`Tur ${st.round} Girişi`, st.next_dst, st.xor_ters_mat, "#A78BFA", subIdx === 2)}
      </div>
    `;

    const c = ops[subIdx].c;
    det.style.setProperty("--dc", c);

    if (subIdx === 0) {
      const termsTxt = st.gf_terms.map(t => `(${hx(t.a)}⊗${hx(t.s)})`).join(" ⊕ ");
      const prodsTxt = st.gf_terms.map(t => `0x${hx(t.prod)}`).join(" ⊕ ");
      const res = st.hill_ters_mat[0][0];
      det.innerHTML = `
        <div class="det-head">
          <div><span class="det-badge">TERS TUR ${st.round} · ADIM 1/3</span><span class="det-title">Transpoz Geri Alma ve GF(2⁸) Ters Hill: A⁻¹ · (Sᵀ)</span></div>
        </div>
        <div class="det-desc">Önce transpoz geri alınır (Sᵀ), ardından Aşama 2'de GF(2⁸) üzerinde hesaplanan A⁻¹ ile çarpılır.</div>
        <div class="det-grid">
          <div class="det-box"><div class="det-lbl">1. Ne Girdi?</div><div class="pair">
            ${detMatCard("Ters Matris A⁻¹", "Aşama 2'den", st.Ai_mat, "#FB7185", [[0,0],[0,1],[0,2],[0,3]])}
            <span class="sym">⊗</span>
            ${detMatCard("Transpoz Sᵀ", "Girişin Transpozu", st.trans_mat, "#22D3EE", [[0,0],[1,0],[2,0],[3,0]])}
          </div></div>
          <div class="det-box"><div class="det-lbl">2. (0,0) Hücresi GF(2⁸) Geri Çözümü</div>
            <div class="math-line">${termsTxt}<br/>= ${prodsTxt} = <span class="hi-out">0x${hx(res)} (${res})</span></div>
          </div>
          <div class="det-box"><div class="det-lbl">3. Ne Çıktı?</div><div class="pair">
            ${detMatCard("Ters Hill Çıktısı", "Ters Adım 2'ye", st.hill_ters_mat, "#34D399", [[0,0]])}
          </div></div>
        </div>
      `;
    } else if (subIdx === 1) {
      const a = st.hill_ters_mat[0][0], res = st.sbox_ters_mat[0][0], h = hx(a);
      det.innerHTML = `
        <div class="det-head">
          <div><span class="det-badge">TERS TUR ${st.round} · ADIM 2/3</span><span class="det-title">Ters AES S-Kutusu (InvSBox)</span></div>
        </div>
        <div class="det-desc">Her byte ters S-Kutusundan geçirilerek S-Kutusu öncesi değerine geri döndürülür.</div>
        <div class="det-grid">
          <div class="det-box"><div class="det-lbl">1. Ne Girdi?</div><div class="pair">
            ${detMatCard("Ters Hill Çıktısı", "Ters Adım 1'den", st.hill_ters_mat, "#FB7185", [[0,0]])}
          </div></div>
          <div class="det-box"><div class="det-lbl">2. Hücre (0,0) Geri Okuması</div>
            <div class="math-line">Girdi <span class="hi-in">0x${h} (${a})</span> → Ters S-Kutusu → <span class="hi-out">0x${hx(res)} (${res})</span></div>
          </div>
          <div class="det-box"><div class="det-lbl">3. Ne Çıktı?</div><div class="pair">
            ${detMatCard("Ters S-Box Çıktısı", "Ters Adım 3'e", st.sbox_ters_mat, "#34D399", [[0,0]])}
          </div></div>
        </div>
      `;
    } else {
      const a = st.sbox_ters_mat[0][0], k = st.K_mat[0][0], res = st.xor_ters_mat[0][0];
      det.innerHTML = `
        <div class="det-head">
          <div><span class="det-badge">TERS TUR ${st.round} · ADIM 3/3</span><span class="det-title">LFSR Anahtarı K${st.round} ile XOR (Geri Alma)</span></div>
        </div>
        <div class="det-desc">Aynı K${st.round} tur anahtarı tekrar XOR'lanarak Tur ${st.round}'in orijinal girişi birebir geri elde edilir.</div>
        <div class="det-grid">
          <div class="det-box"><div class="det-lbl">1. Ne Girdi?</div><div class="pair">
            ${detMatCard("Ters S-Box", "Ters Adım 2'den", st.sbox_ters_mat, "#34D399", [[0,0]])}
            <span class="sym">⊕</span>
            ${detMatCard(`Aynı K${st.round}`, "LFSR'den", st.K_mat, "#A78BFA", [[0,0]])}
          </div></div>
          <div class="det-box"><div class="det-lbl">2. Hücre (0,0) Açık Hesabı</div>
            <div class="math-line"><span class="hi-in">0x${hx(a)}</span> ⊕ <span class="hi-key">0x${hx(k)}</span> = <span class="hi-out">0x${hx(res)} (${res})</span><br/>
            <span style="color:#94A3B8;font-size:0.75rem;">İkilik: ${bin8(a)} ⊕ ${bin8(k)} = <b>${bin8(res)}</b></span></div>
          </div>
          <div class="det-box"><div class="det-lbl">3. Ne Çıktı?</div><div class="pair">
            ${detMatCard(`Tur ${st.round} Girişi`, st.next_dst, st.xor_ters_mat, "#22D3EE", [[0,0]])}
          </div></div>
        </div>
      `;
    }
  }

  // Yalnızca şifre çözme tamamlandığında (en son adım olan CBC Tersi'nde) doğrulama mesajını göster
  const slot = document.getElementById("finalBannerSlot");
  if (DATA.yon === "dec" && sIdx === STAGES.length - 1 && DATA.verified_ok) {
    slot.innerHTML = `
      <div class="final-ok-banner">
        ✓ Blok ${DATA.blok_no} orijinal 128-bit değerlerine birebir geri döndü ve PKCS#7 tamamlaması kaldırıldı → Çözülen Metin: <b>${DATA.plain_text}</b>
      </div>
    `;
  } else {
    slot.innerHTML = "";
  }

  requestAnimationFrame(syncHeight);
}

function goNext() {
  const st = STAGES[sIdx];
  if (st.type !== "single" && subIdx < 2) {
    subIdx++;
  } else {
    sIdx = (sIdx + 1) % STAGES.length;
    subIdx = 0;
  }
  renderAll();
}

function goPrev() {
  const st = STAGES[sIdx];
  if (st.type !== "single" && subIdx > 0) {
    subIdx--;
  } else {
    sIdx = (sIdx - 1 + STAGES.length) % STAGES.length;
    subIdx = STAGES[sIdx].type === "single" ? 0 : 2;
  }
  renderAll();
}

function stopPlay() {
  if (playTimer) { clearInterval(playTimer); playTimer = null; }
  const btn = document.getElementById("bPlay");
  btn.textContent = "▶ Sırayla Anlat";
  btn.classList.remove("playing");
}

function startPlay() {
  stopPlay();
  const btn = document.getElementById("bPlay");
  btn.textContent = "⏸ Duraklat";
  btn.classList.add("playing");
  playTimer = setInterval(goNext, 1900);
}

document.getElementById("bNext").onclick = () => { stopPlay(); goNext(); };
document.getElementById("bPrev").onclick = () => { stopPlay(); goPrev(); };
document.getElementById("bPlay").onclick = () => { if (playTimer) stopPlay(); else startPlay(); };

if (typeof ResizeObserver !== "undefined") {
  new ResizeObserver(syncHeight).observe(document.getElementById("boardRoot"));
}
if (document.fonts && document.fonts.ready) {
  document.fonts.ready.then(syncHeight);
}
window.addEventListener("load", syncHeight);
window.addEventListener("resize", syncHeight);

renderAll();
setTimeout(syncHeight, 120);
</script>
</body>
</html>"""

    components.html(board_template.replace("__PAYLOAD_JSON__", payload_json), height=760, scrolling=False)


def mat4_card(baslik: str, kaynak: str, M: Matris4x4, renk: str = "#22D3EE", bicim: str = "hex") -> str:
    cells: List[str] = []
    for r in range(4):
        for c in range(4):
            v = M[r][c]
            txt = f"{v:02X}" if bicim == "hex" else str(v)
            cells.append(f'<div class="mat-cell">{txt}</div>')
    return (
        f'<div class="mat-card" style="--mat-accent:{renk};">'
        f'<div class="mat-src">{kaynak}</div>'
        f'<div class="mat-title">{baslik}</div>'
        f'<div class="mat4-grid">{"".join(cells)}</div>'
        f'</div>'
    )


def render_eq_strip(ogeler: List[str]) -> None:
    parcalar: List[str] = []
    for o in ogeler:
        if o.startswith("<div"):
            parcalar.append(o)
        else:
            parcalar.append(f'<div class="eq-op">{o}</div>')
    render_html(f'<div class="eq-strip">{"".join(parcalar)}</div>')


def render_sbox_highlight_table(girdi_byte: int) -> None:
    hedef_r = girdi_byte >> 4
    hedef_c = girdi_byte & 0x0F

    hdr = "<th>Y\\X</th>" + "".join(
        f'<th class="{"sbox-hdr-hi" if c == hedef_c else ""}">{c:X}</th>' for c in range(16)
    )
    rows: List[str] = []
    for r in range(16):
        r_hdr = f'<th class="{"sbox-hdr-hi" if r == hedef_r else ""}">{r:X}</th>'
        tds: List[str] = []
        for c in range(16):
            val = AES_SBOX[r * 16 + c]
            if r == hedef_r and c == hedef_c:
                cls = "sbox-hit"
            elif r == hedef_r or c == hedef_c:
                cls = "sbox-rc"
            else:
                cls = ""
            tds.append(f'<td class="{cls}">{val:02X}</td>')
        rows.append(f"<tr>{r_hdr}{''.join(tds)}</tr>")

    render_html(f"""
    <div class="pro-table-wrap">
    <table class="sbox-table">
    <thead><tr>{hdr}</tr></thead>
    <tbody>{"".join(rows)}</tbody>
    </table>
    </div>
    """)


def render_utf8_and_blocks(metin: str, ham_veri: bytes, tamamlanmis: bytes, eklenen: int) -> None:
    rows: List[str] = []
    for ch in metin:
        b_arr = ch.encode("utf-8")
        dec_s = " ".join(str(b) for b in b_arr)
        hex_s = " ".join(f"{b:02X}" for b in b_arr)
        bin_s = " ".join(f"{b:08b}" for b in b_arr)
        rows.append(
            f"<tr>"
            f'<td style="font-size:1.1rem;font-weight:800;color:#FFFFFF;">{html.escape(ch)}</td>'
            f'<td><span class="pill pill-indigo">U+{ord(ch):04X}</span></td>'
            f'<td style="color:#67E8F9;font-weight:800;">{dec_s}</td>'
            f'<td><span class="pill pill-cyan">{hex_s}</span></td>'
            f'<td style="color:#E2E8F0;">{bin_s}</td>'
            f"</tr>"
        )

    ham_len = len(ham_veri)
    etiketler = byte_etiketleri_olustur(metin, tamamlanmis)
    blok_cards: List[str] = []
    for b_idx in range(0, len(tamamlanmis), 16):
        chips: List[str] = []
        for j in range(16):
            pos = b_idx + j
            val = tamamlanmis[pos]
            is_pad = pos >= ham_len
            cls = "b-chip b-chip-pad" if is_pad else "b-chip"
            chips.append(f'<span class="{cls}">{etiketler[pos]} → {val:02X}</span>')
        blok_cards.append(
            f'<div class="byte-block">'
            f'<div class="byte-block-lbl">Blok {(b_idx // 16) + 1} (16 Byte = 128-Bit = 4×4 Matris)</div>'
            f'<div class="byte-grid16">{"".join(chips)}</div>'
            f'</div>'
        )

    render_html(f"""
    <div class="pro-table-wrap">
    <table class="pro-table">
    <thead>
    <tr><th>Karakter</th><th>Unicode</th><th>Ondalık</th><th>Hex (GF2⁸)</th><th>İkilik (8-bit UTF-8)</th></tr>
    </thead>
    <tbody>{"".join(rows)}</tbody>
    </table>
    </div>
    <div class="formula-callout">
    <b>128-Bit Bloklama ve PKCS#7 Tamamlama:</b> Ham veri <span class="mono">{ham_len} byte</span> →
    16-byte blok boyutuna tamamlamak için sona <span class="mono">{eklenen} adet 0x{eklenen:02X} ({eklenen})</span>
    eklendi (sarı kutular) → Toplam <b>{len(tamamlanmis)} byte ({len(tamamlanmis) // 16} blok)</b>.
    <div class="block-strip">{"".join(blok_cards)}</div>
    </div>
    """)


def frekans_grafigi_ciz(acik_bytelar: bytes, sifreli_bytelar: bytes):
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6))
    fig.patch.set_facecolor("#0A1222")
    for ax in axes:
        ax.set_facecolor("#0F1A30")
        ax.tick_params(colors="#E2E8F0", labelsize=9.5)
        ax.xaxis.label.set_color("#E2E8F0")
        ax.yaxis.label.set_color("#E2E8F0")
        ax.title.set_color("#FFFFFF")
        for spine in ax.spines.values():
            spine.set_color("#3B4D6B")
        ax.grid(color="#3B4D6B", alpha=0.4, linestyle="--")

    p_say = np.bincount(np.frombuffer(acik_bytelar, dtype=np.uint8), minlength=256)
    c_say = np.bincount(np.frombuffer(sifreli_bytelar, dtype=np.uint8), minlength=256)

    axes[0].bar(range(256), p_say, color="#38BDF8", width=1.15, alpha=0.95)
    axes[0].set_title("Açık Metin Byte Frekansı (Frekans Analizine Açık)", fontsize=11, fontweight="bold", pad=8)
    axes[0].set_xlabel("Byte Değeri (0–255)", fontsize=9.5)
    axes[0].set_ylabel("Sıklık", fontsize=9.5)

    axes[1].bar(range(256), c_say, color="#34D399", width=1.15, alpha=0.95)
    axes[1].set_title("KMH-128 (CBC) Şifreli Metin Dağılımı (Tekdüze)", fontsize=11, fontweight="bold", pad=8)
    axes[1].set_xlabel("Byte Değeri (0–255)", fontsize=9.5)
    axes[1].set_ylabel("Sıklık", fontsize=9.5)

    fig.tight_layout()
    return fig


# =============================================================================
# YAN MENÜ (GERÇEK 4x4 MATRİS GİRİŞİ + 128-BİT LFSR AYARLARI)
# =============================================================================

with st.sidebar:
    render_html("""
    <div style="padding:6px 2px 14px 2px;border-bottom:1px solid rgba(56,189,248,0.22);margin-bottom:14px;">
    <div style="font-size:1.2rem;font-weight:800;color:#67E8F9;letter-spacing:0.02em;">🎛️ KONTROL PANELİ</div>
    <div style="font-size:0.84rem;color:#CBD5E1;margin-top:2px;">KMH-128 Anahtar & Mimari Ayarları</div>
    </div>
    """)

    st.markdown("#### 1. 4×4 Hill Matrisi $A$ ($GF(2^8)$)")
    st.caption("Hücre değerleri 0–255 arası (veya 0x02 gibi Hex)")

    with st.container():
        render_html('<div class="mat-bracket-marker"></div>')
        for _r in range(4):
            _cols = st.columns(4, gap="small")
            for _c in range(4):
                _cols[_c].text_input(
                    f"a_{_r}_{_c}",
                    key=f"mat_{_r}_{_c}",
                    max_chars=4,
                    label_visibility="collapsed",
                )

    b_col1, b_col2 = st.columns(2)
    b_col1.button("📚 AES MDS", use_container_width=True, on_click=aes_matrisi_yukle, key="btn_preset_mat")
    b_col2.button("🎲 Rastgele", use_container_width=True, on_click=rastgele_tersinir_matris_uret, key="btn_rand_mat")

    hill_A, mat_hata = hucrelerden_matris_oku()
    if mat_hata is not None or hill_A is None:
        render_html(f"""
        <div class="status-box status-err">
        <span class="dot" style="background:#FB7185;"></span>
        <span>{mat_hata}</span>
        </div>
        """)
    else:
        h_analiz = hill_matris_analiz_gf(hill_A)
        if h_analiz["tersinir"]:
            render_html(f"""
            <div class="status-box status-ok">
            <span class="dot" style="background:#34D399;"></span>
            <span>Tersinir (GF2⁸) | det(A) = 0x{h_analiz['det_gf']:02X}</span>
            </div>
            """)
        else:
            render_html("""
            <div class="status-box status-err">
            <span class="dot" style="background:#FB7185;"></span>
            <span>Tersinir Değil! det(A) = 0 (GF2⁸)</span>
            </div>
            """)

    st.divider()
    st.markdown("#### 2. 128-Bit LFSR Anahtarı ($\\sigma_0$)")
    lfsr_hex = st.text_input("32 Hex karakter (128 bit)", max_chars=32, key="key_lfsr") or ""
    st.button("⚡ Rastgele 128-Bit Anahtar", use_container_width=True, on_click=rastgele_lfsr_uret, key="btn_rand_lfsr")

    st.divider()
    tur_sayisi = int(st.slider("Tur Sayısı (R)", min_value=1, max_value=12, key="key_rounds"))

    render_html("""
    <div style="background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.34);border-radius:12px;padding:11px 13px;font-size:0.83rem;color:#E2E8F0;line-height:1.55;margin-top:10px;">
    <b style="color:#67E8F9;">Çalışma Kipi: CBC (128-Bit)</b><br/>
    Her 16-byte açık blok, bir önceki şifreli blok (ilk blokta 16-byte IV) ile XOR'lanarak şifrelenir.
    </div>
    """)

    st.divider()
    render_html("""
    <div style="background:rgba(34,211,238,0.08);border:1px solid rgba(34,211,238,0.3);border-radius:12px;padding:11px 13px;font-size:0.83rem;color:#E2E8F0;line-height:1.55;">
    <b style="color:#67E8F9;">Kerckhoffs Prensibi:</b><br/>
    Tüm katmanlar ve GF(2⁸) polinomu açıktır; güvenlik <b>128-bit LFSR anahtarı</b> ve <b>4×4 Hill matrisi A</b> üzerine kuruludur.
    </div>
    """)

# =============================================================================
# ÜST BANNER VE 3-KARTLI ÜST MENÜ
# =============================================================================

render_html(f"""
<div class="hero-banner">
<div class="hero-title">🔐 KMH-128: Modern Klasik–Modern Hibrit Kriptosistem</div>
<div class="hero-sub">128-bit (4×4) CBC blok şifre mimarisi: Doğrusal Olmayan Filtreli 128-bit LFSR → AES S-Kutusu → GF(2⁸) 4×4 Hill Matrisi + Transpoz.</div>
<div class="badge-row">
<span class="pill pill-cyan">BLOK: 128-BIT (4×4 BYTE)</span>
<span class="pill pill-amber">LFSR: 128-BİT + S-BOX FİLTRE</span>
<span class="pill pill-emerald">ARİTMETİK: GF(2⁸) mod 0x11B</span>
<span class="pill pill-indigo">TUR: {tur_sayisi} | KİP: CBC</span>
</div>
</div>
""")

if mat_hata is not None or hill_A is None:
    st.error(f"Matris Hatası: {mat_hata}")
    st.stop()

try:
    sifreleyici = KMH128(hill_A, lfsr_hex, tur_sayisi=tur_sayisi)
except ValueError as err:
    st.error(f"Anahtar Hatası: {err}")
    st.stop()

render_html('<div class="nav-bar-label">Çalışma Alanı Seçimi</div>')
NAV_ITEMS = [
    ("metin", "📝  Metin Şifreleme & Çözme"),
    ("adim", "🔍  Adım Adım Anlatım"),
    ("test", "📊  Güvenlik Testleri"),
]
nav_cols = st.columns(3, gap="medium")
for col, (nav_id, nav_label) in zip(nav_cols, NAV_ITEMS):
    is_active = st.session_state["aktif_sayfa"] == nav_id
    col.button(
        nav_label,
        type="primary" if is_active else "secondary",
        use_container_width=True,
        on_click=sayfa_sec,
        args=(nav_id,),
        key=f"nav_btn_{nav_id}",
    )
render_html('<div class="nav-divider"></div>')

aktif_sayfa = st.session_state["aktif_sayfa"]

# =============================================================================
# SAYFA 1: METİN ŞİFRELEME VE ÇÖZME (128-BIT CBC)
# =============================================================================

if aktif_sayfa == "metin":
    render_pipeline_svg(tur_sayisi)

    col_s, col_c = st.columns(2, gap="large")

    with col_s:
        render_step_header("ŞİFRELEME", "Açık Metinden Şifreli Metne", "128-Bit CBC Kipi", "#22D3EE", "rgba(34,211,238,0.14)")
        metin_in = st.text_area(
            "Açık Metin (Türkçe / UTF-8 destekli)",
            value="Akdeniz Üniversitesi Matematik Bölümü — KMH-128 Projesi",
            height=125,
            key="enc_plain_in",
        ) or ""

        if st.button("🚀 Metni 128-Bit CBC ile Şifrele", type="primary", use_container_width=True, key="btn_enc"):
            if not metin_in:
                st.warning("Lütfen şifrelenecek bir metin gir.")
            else:
                ham = metin_in.encode("utf-8")
                iv, ct = sifreleyici.sifrele_cbc(ham)
                iv_hex = iv.hex().upper()
                ct_hex = ct.hex().upper()

                st.session_state["enc_ct_out"] = ct_hex
                st.session_state["enc_iv_out"] = iv_hex
                st.session_state["dec_ct_in"] = ct_hex
                st.session_state["dec_iv_in"] = iv_hex
                st.session_state["dec_lfsr_in"] = lfsr_hex.strip().upper()
                st.session_state["son_cig"] = cig_etkisi_testi(sifreleyici, ham)

        if st.session_state["enc_ct_out"]:
            st.text_input("Başlangıç Vektörü — IV (Hex, 16 Byte / 128-Bit)", key="enc_iv_out")
            st.text_area("Şifreli Metin (Hex)", height=115, key="enc_ct_out")
            mc1, mc2 = st.columns(2)
            mc1.metric("Çığ Etkisi (1-bit değişim)", f"%{st.session_state['son_cig']:.2f}", "İdeal ~%50")
            mc2.metric("Çıktı Uzunluğu", f"{len(st.session_state['enc_ct_out']) // 2} Byte", f"{tur_sayisi} Tur · CBC")

    with col_c:
        render_step_header("ŞİFRE ÇÖZME", "Doğrulama & Hatalı Anahtar Testi", "Tek tıkla test et", "#34D399", "rgba(52,211,153,0.14)")
        coz_lfsr = st.text_input("Çözme 128-Bit LFSR Anahtarı (32 Hex)", max_chars=32, key="dec_lfsr_in") or ""

        q1, q2 = st.columns(2)
        q1.button("✅ Doğru Anahtarı Yükle", use_container_width=True, on_click=dogru_anahtari_yukle, key="btn_ok_key")
        q2.button("⚠️ 1-Bit Hatalı Anahtar", use_container_width=True, on_click=tek_bit_boz_anahtar, key="btn_bad_key")

        ct_hex_in = st.text_area("Şifreli Metin (Hex)", height=115, key="dec_ct_in") or ""
        iv_hex_in = st.text_input("Başlangıç Vektörü — IV (Hex, 16 Byte)", key="dec_iv_in") or ""

        if st.button("🔓 Şifreyi Çöz ve Doğrula", type="primary", use_container_width=True, key="btn_dec"):
            if not ct_hex_in.strip() or not iv_hex_in.strip():
                st.warning("Önce sol taraftan bir metin şifrele (Şifreli metin ve 16-byte IV gereklidir).")
            else:
                try:
                    cozucu = KMH128(hill_A, coz_lfsr, tur_sayisi=tur_sayisi)
                    ct_bytelar = bytes.fromhex(ct_hex_in.strip())
                    iv_bytelar = bytes.fromhex(iv_hex_in.strip())
                    cozulmus = cozucu.coz_cbc(ct_bytelar, iv_bytelar).decode("utf-8")
                    st.session_state["dec_plain_out"] = cozulmus
                    st.success("✓ Şifre başarıyla çözüldü ve bütünlük doğrulandı!")
                    st.text_area("Çözülen Açık Metin", height=110, key="dec_plain_out")
                except Exception as exc:
                    st.error(f"✗ Şifre çözülemedi (Yanlış anahtar, yanlış IV veya bozulmuş veri): {exc}")

# =============================================================================
# SAYFA 2: ADIM ADIM ANLATIM (4 AŞAMALI FERAH SUNUM MODU)
# =============================================================================

elif aktif_sayfa == "adim":
    c_metin, c_bicim = st.columns([3, 1], gap="medium")
    with c_metin:
        iz_metin = st.text_input(
            "İncelenecek Açık Metin (Örn: 1 blokluk kısa bir metin)",
            value="Akdeniz Kripto!",
            key="trace_text_in",
        ) or ""
    with c_bicim:
        bicim_sec = st.radio(
            "Detay Matris Gösterimi",
            options=["Hex (00–FF)", "Ondalık (0–255)"],
            key="trace_fmt_radio",
        ) or "Hex (00–FF)"
    bicim = "hex" if bicim_sec.startswith("Hex") else "dec"

    if not iz_metin:
        st.warning("Adımları görmek için yukarıya kısa bir metin yaz.")
    else:
        iz = sifreleyici.tam_iz_olustur(iz_metin.encode("utf-8"))

        ASAMALAR = [
            (1, "1️⃣  Metin & 128b Blok"),
            (2, "2️⃣  GF(2⁸) Hill & LFSR"),
            (3, "3️⃣  Şifreleme Haritası"),
            (4, "4️⃣  Şifre Çözme Haritası"),
        ]
        st_cols = st.columns(4, gap="small")
        aktif_asama = int(st.session_state["aktif_asama"])
        for col, (a_no, a_lbl) in zip(st_cols, ASAMALAR):
            col.button(
                a_lbl,
                type="primary" if aktif_asama == a_no else "secondary",
                use_container_width=True,
                on_click=asama_sec,
                args=(a_no,),
                key=f"stage_btn_{a_no}",
            )

        render_html(f"""
        <div class="progress-track">
        <div class="progress-fill" style="width:{aktif_asama * 25}%;"></div>
        </div>
        """)

        if aktif_asama == 1:
            render_step_header(
                "AŞAMA 1 / 4",
                "Metnin Sayılara Dönüşümü (UTF-8) ve 16-Byte (128-Bit) Bloklama",
                "Her 16 byte bir 4×4 durum matrisi oluşturur",
                "#38BDF8",
                "rgba(56,189,248,0.16)",
            )
            render_utf8_and_blocks(iz_metin, iz["ham_veri"], iz["tamamlanmis_veri"], iz["eklenen_padding"])

        elif aktif_asama == 2:
            hb = sifreleyici.hill_bilgi
            render_step_header(
                "BÖLÜM A",
                "4×4 Hill Matrisinin GF(2⁸) Üzerinde Tersinirlik İspatı",
                "İndirgenemez Polinom: p(x) = x⁸ + x⁴ + x³ + x + 1 (0x11B)",
                "#FB7185",
                "rgba(251,113,133,0.16)",
            )
            render_html(f"""
            <div class="formula-callout">
            • <b>Sonlu Cisim Avantajı:</b> GF(2⁸) bir cisim olduğu için 0 dışındaki her elemanın çarpımsal tersi vardır; dolayısıyla bir 4×4 matrisin tersinir olması için yalnızca <b>det(A) ≠ 0</b> yeterlidir.<br/>
            • <b>Determinant (GF2⁸):</b> det(A) = <span class="mono">0x{hb['det_gf']:02X} ({hb['det_gf']})</span> ≠ 0 → Gauss-Jordan elemesiyle <span class="mono">A⁻¹</span> benzersiz olarak hesaplanır.<br/>
            • <b>Birim Matris Doğrulaması:</b> GF(2⁸) üzerinde <span class="mono">A ⊗ A⁻¹ = I₄</span> sağlandığı aşağıda doğrulanmıştır.
            </div>
            """)
            render_eq_strip([
                mat4_card("Şifreleme Matrisi A", "Sol Menüdeki Anahtar", sifreleyici.A, "#FB7185", bicim),
                "⊗",
                mat4_card("Çözme Matrisi A⁻¹", "GF(2⁸) Gauss-Jordan", sifreleyici.A_ters, "#34D399", bicim),
                "=",
                mat4_card("Birim Matris I₄", "Doğrulama (GF2⁸)", hb["dogrulama"], "#22D3EE", "dec"),
            ])

            render_step_connector(f"▼ Bölüm B: 128-Bit Filtreli LFSR ile {tur_sayisi + 1} Adet 4×4 Anahtar Matrisinin Üretimi")

            render_step_header(
                "BÖLÜM B",
                f"Canlı 128-Bit Doğrusal Olmayan Filtreli LFSR Stüdyosu (K₁ .. K_{tur_sayisi + 1})",
                "Her tur anahtarı 16 byte = 4×4 matris",
                "#FBBF24",
                "rgba(251,191,36,0.16)",
            )
            render_interactive_lfsr_studio(sifreleyici)

        elif aktif_asama == 3:
            blok_sayisi = len(iz["bloklar"])
            if blok_sayisi > 1:
                if int(st.session_state.get("enc_blk_sel", 1)) > blok_sayisi:
                    st.session_state["enc_blk_sel"] = 1
                secili_no = int(
                    st.selectbox(
                        f"Yolculuğunu izlemek istediğin 128-bit bloğu seç (Toplam {blok_sayisi} blok):",
                        options=list(range(1, blok_sayisi + 1)),
                        format_func=lambda b: f"Blok {b} / {blok_sayisi}  →  Açık Hex: {iz['bloklar'][b - 1]['acik_blok'].hex().upper()}",
                        key="enc_blk_sel",
                    )
                    or 1
                )
            else:
                secili_no = 1

            b_iz = iz["bloklar"][secili_no - 1]
            render_unified_journey_board("enc", b_iz, sifreleyici, bicim)

            t1_giris = b_iz["sifreleme_izi"]["turlar"][0]["xor_sonrasi"][0][0]
            if st.checkbox(
                f"16×16 AES S-Kutusu tablosunda Tur 1 (0,0) hücresinin ({t1_giris >> 4:X}, {t1_giris & 0x0F:X}) kesişimini aç",
                value=False,
                key="enc_sbox_chk",
            ):
                render_sbox_highlight_table(t1_giris)

        elif aktif_asama == 4:
            blok_sayisi = len(iz["bloklar"])
            if blok_sayisi > 1:
                if int(st.session_state.get("dec_blk_sel", 1)) > blok_sayisi:
                    st.session_state["dec_blk_sel"] = 1
                secili_no = int(
                    st.selectbox(
                        f"Geri çözümünü izlemek istediğin 128-bit bloğu seç (Toplam {blok_sayisi} blok):",
                        options=list(range(1, blok_sayisi + 1)),
                        format_func=lambda b: f"Blok {b} / {blok_sayisi}  →  Şifreli Hex: {iz['bloklar'][b - 1]['sifreli_blok'].hex().upper()}",
                        key="dec_blk_sel",
                    )
                    or 1
                )
            else:
                secili_no = 1

            b_iz = iz["bloklar"][secili_no - 1]
            cozulen_metin = iz["cozulen_veri"].decode("utf-8")
            dogrulandi = bool(b_iz["eslesti"] and cozulen_metin == iz_metin)

            render_unified_journey_board(
                "dec",
                b_iz,
                sifreleyici,
                bicim,
                cozulen_metin=cozulen_metin,
                dogrulandi=dogrulandi,
            )

        st.divider()
        prev_c, mid_c, next_c = st.columns([1.4, 2.2, 1.4])
        if aktif_asama > 1:
            prev_c.button(
                f"◀ Önceki Aşama ({aktif_asama - 1}/4)",
                use_container_width=True,
                on_click=asama_sec,
                args=(aktif_asama - 1,),
                key="btn_stage_prev",
            )
        mid_c.markdown(
            f"<div style='text-align:center;padding-top:10px;color:#94A3B8;font-weight:700;'>"
            f"Aşama {aktif_asama} / 4</div>",
            unsafe_allow_html=True,
        )
        if aktif_asama < 4:
            next_c.button(
                f"Sonraki Aşama ({aktif_asama + 1}/4) ▶",
                type="primary",
                use_container_width=True,
                on_click=asama_sec,
                args=(aktif_asama + 1,),
                key="btn_stage_next",
            )

# =============================================================================
# SAYFA 3: İSTATİSTİKSEL VE FREKANS ANALİZİ TESTLERİ
# =============================================================================

elif aktif_sayfa == "test":
    render_step_header(
        "GÜVENLİK ANALİZİ",
        "Ders Notundaki Rastgelelik ve Frekans Analizi Testleri (KMH-128)",
        "Dengelilik · Run Sayısı · Otokorelasyon · Çığ Etkisi",
        "#34D399",
        "rgba(52,211,153,0.16)",
    )
    test_metni = st.text_area(
        "Analiz Edilecek Metin",
        value=(
            "Akdeniz Üniversitesi Matematik Bölümü Kriptografiye Giriş dersi projesi: "
            "KMH-128 hibrit kriptosistemi 128-bit blok boyutu, 128-bit doğrusal olmayan "
            "filtreli LFSR, AES S-Kutusu, GF(2^8) üzerinde 4x4 Hill matrisi ve 10 tur CBC "
            "zincirlemesi ile modern kriptografik güvenlik standartlarını hedefler. "
        ) * 3,
        height=125,
        key="stat_in",
    ) or ""

    if st.button("📈 Güvenlik Karnesini Oluştur", type="primary", key="btn_stat"):
        if not test_metni.strip():
            st.warning("Test için bir metin gir.")
        else:
            ham_t = test_metni.encode("utf-8")
            _, ct_t = sifreleyici.sifrele_cbc(ham_t)
            sonuc = istatistiksel_testler(ct_t)
            cig = cig_etkisi_testi(sifreleyici, ham_t)

            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Dengelilik (1 Oranı)", f"%{sonuc['bir_orani_%']}", f"1: {sonuc['bir_sayisi']} / 0: {sonuc['sifir_sayisi']}")
            m2.metric("Run Sayısı", f"{sonuc['run_sayisi']}", f"Beklenen: {sonuc['beklenen_run']:.0f}")
            m3.metric("Çığ Etkisi (1-bit)", f"%{cig:.2f}", "İdeal ~%50")
            m4.metric("Toplam Şifreli Bit", f"{sonuc['toplam_bit']} bit", f"{tur_sayisi} Tur · CBC")

            denge_ok = 45.0 <= sonuc["bir_orani_%"] <= 55.0
            run_sapma = abs(sonuc["run_sayisi"] - sonuc["beklenen_run"]) / sonuc["beklenen_run"]
            run_ok = run_sapma <= 0.12
            cig_ok = 44.0 <= cig <= 56.0

            render_html(f"""
            <div class="glass-card" style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;">
            <span style="font-weight:800;color:#F8FAFC;margin-right:6px;">Otomatik Test Karnesi:</span>
            <span class="pill {'pill-emerald' if denge_ok else 'pill-amber'}">{'✓' if denge_ok else '•'} Dengelilik: {'BAŞARILI' if denge_ok else 'SINIRDA'}</span>
            <span class="pill {'pill-emerald' if run_ok else 'pill-amber'}">{'✓' if run_ok else '•'} Run Sayısı: {'BAŞARILI' if run_ok else 'SINIRDA'}</span>
            <span class="pill {'pill-emerald' if cig_ok else 'pill-amber'}">{'✓' if cig_ok else '•'} Çığ Etkisi: {'BAŞARILI' if cig_ok else 'SINIRDA'}</span>
            </div>
            """)

            st.markdown("#### Frekans Analizine Karşı Direnç (Byte Sıklık Dağılımı)")
            f_fr = frekans_grafigi_ciz(ham_t, ct_t)
            st.pyplot(f_fr)
            plt.close(f_fr)

            st.markdown("#### Otokorelasyon Testi — $C(\\tau)$ (İdeal: 0'a yakın)")
            ac = sonuc["otokorelasyon"]
            ac_rows = "".join(
                f"<tr><td style='font-weight:700;'>τ = {tau}</td>"
                f"<td style='color:#67E8F9;font-weight:800;font-size:1.02rem;'>{val:+.4f}</td>"
                f"<td><span class='pill {'pill-emerald' if abs(val) < 0.08 else 'pill-amber'}'>"
                f"{'✓ Düşük İlinti' if abs(val) < 0.08 else 'Orta İlinti'}</span></td></tr>"
                for tau, val in ac.items()
            )
            render_html(f"""
            <div class="pro-table-wrap" style="max-width:560px;">
            <table class="pro-table">
            <thead><tr><th>Kaydırma Miktarı (τ)</th><th>Otokorelasyon C(τ)</th><th>Değerlendirme</th></tr></thead>
            <tbody>{ac_rows}</tbody>
            </table>
            </div>
            """)

# Aşama veya sayfa geçişi yapıldıysa pencereyi en yukarı al
if st.session_state.pop("yukari_kaydir", False):
    sayfayi_yukari_kaydir()
