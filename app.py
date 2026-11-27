import html
import random
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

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

# 128-bit LFSR kaydırmasında çapraz eşleşen 15 byte için yüksek kontrastlı renk paleti
SHIFT_PALETTE: List[Tuple[str, str, str]] = [
    ("#F87171", "rgba(248,113,113,0.16)", "#FECACA"),  # 0: Mercan
    ("#FB923C", "rgba(251,146,60,0.16)", "#FED7AA"),   # 1: Turuncu
    ("#FBBF24", "rgba(251,191,36,0.16)", "#FEF08A"),   # 2: Kehribar
    ("#A3E635", "rgba(163,230,53,0.16)", "#D9F99D"),   # 3: Fıstık
    ("#2DD4BF", "rgba(45,212,191,0.16)", "#99F6E4"),   # 4: Turkuaz
    ("#38BDF8", "rgba(56,189,248,0.16)", "#BAE6FD"),   # 5: Gök Mavisi
    ("#60A5FA", "rgba(96,165,250,0.16)", "#BFDBFE"),   # 6: Mavi
    ("#818CF8", "rgba(129,140,248,0.16)", "#C7D2FE"),  # 7: İndigo
    ("#E879F9", "rgba(232,121,249,0.16)", "#F5D0FE"),  # 8: Fuşya
    ("#F472B6", "rgba(244,114,182,0.16)", "#FBCFE8"),  # 9: Pembe
    ("#FB7185", "rgba(251,113,133,0.16)", "#FECDD3"),  # 10: Gül
    ("#F59E0B", "rgba(245,158,11,0.16)", "#FDE68A"),   # 11: Altın
    ("#4ADE80", "rgba(74,222,128,0.16)", "#BBF7D0"),   # 12: Nane
    ("#22D3EE", "rgba(34,211,238,0.16)", "#A5F3FC"),   # 13: Camgöbeği
    ("#C084FC", "rgba(192,132,252,0.16)", "#E9D5FF"),  # 14: Leylak
]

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
    "lfsr_key_idx": 0,
    "lfsr_byte_idx": 0,
    "enc_stage_idx": 0,
    "enc_sub_idx": 0,
    "dec_stage_idx": 0,
    "dec_sub_idx": 0,
    "enc_blk_sel": 1,
    "dec_blk_sel": 1,
    "inspect_r": 0,
    "inspect_c": 0,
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


def lfsr_anahtar_sec(k_idx: int) -> None:
    st.session_state["lfsr_key_idx"] = k_idx
    st.session_state["lfsr_byte_idx"] = 0


def lfsr_hucre_sec(r: int, c: int) -> None:
    st.session_state["lfsr_byte_idx"] = r * 4 + c


def journey_asama_sec(yon: str, s_idx: int) -> None:
    st.session_state[f"{yon}_stage_idx"] = s_idx
    st.session_state[f"{yon}_sub_idx"] = 0


def journey_sub_sec(yon: str, sub_idx: int) -> None:
    st.session_state[f"{yon}_sub_idx"] = sub_idx


def blok_sec(state_key: str, blok_no: int) -> None:
    st.session_state[state_key] = blok_no


def hucre_sec(r: int, c: int) -> None:
    st.session_state["inspect_r"] = r
    st.session_state["inspect_c"] = c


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
# ÖZEL CSS — KLAVYESİZ BUTON SEÇİCİLER, YÜKSEK KONTRASTLI HÜCRELER, SIFIR BOŞLUK
# =============================================================================

CUSTOM_CSS = """
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@500;600;700;800&display=swap');

:root {
    --border-soft: rgba(148, 163, 184, 0.22);
    --text-bright: #F8FAFC;
    --text-body: #E2E8F0;
}

@keyframes flowDash {
    to { stroke-dashoffset: -28; }
}

@keyframes statusDot {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.45; transform: scale(1.25); }
}

html, body, [data-testid="stAppViewContainer"] {
    background: #070C18 !important;
    background-image: radial-gradient(ellipse at 18% 0%, #13203D 0%, #070C18 55%, #050810 100%) !important;
    background-attachment: fixed !important;
    color: var(--text-bright) !important;
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-size: 16px !important;
}

p, li, span, label, .stMarkdown {
    color: var(--text-body);
    line-height: 1.6;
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
    background: rgba(6, 10, 20, 0.85) !important;
}

[data-testid="stSidebar"] {
    background: linear-gradient(180deg, #0B1325 0%, #070C18 100%) !important;
    border-right: 1px solid rgba(56, 189, 248, 0.22) !important;
}

/* Gizli işaretçiler ve 0px scroll iframe boşluk bırakmasın */
[data-testid="stElementContainer"]:has(iframe[height="0"]),
[data-testid="stElementContainer"]:has(.mat-bracket-marker),
[data-testid="stElementContainer"]:has(.cmat-marker),
[data-testid="stElementContainer"]:has(.eq-strip-marker),
[data-testid="stElementContainer"]:has(.chip-bar-marker) {
    height: 0 !important;
    min-height: 0 !important;
    margin: 0 !important;
    padding: 0 !important;
    overflow: hidden !important;
    opacity: 0 !important;
    pointer-events: none !important;
}

/* Klavye Açmayan Sabit Buton Seçici Şeridi (Tur / Anahtar / Blok) */
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .chip-bar-marker) {
    background: rgba(8, 14, 27, 0.88);
    border: 1px solid rgba(56, 189, 248, 0.28);
    border-radius: 14px;
    padding: 10px 12px 12px 12px;
    gap: 6px !important;
    margin-bottom: 10px;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .chip-bar-marker) [data-testid="stHorizontalBlock"] {
    display: grid !important;
    grid-template-columns: repeat(auto-fit, minmax(92px, 1fr)) !important;
    gap: 6px !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .chip-bar-marker) [data-testid="stColumn"] {
    width: 100% !important;
    min-width: 0 !important;
    flex: unset !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .chip-bar-marker) .stButton > button {
    width: 100% !important;
    min-height: 36px !important;
    padding: 5px 6px !important;
    border-radius: 9px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.82rem !important;
    font-weight: 800 !important;
}

.chip-bar-title {
    font-size: 0.82rem;
    font-weight: 800;
    letter-spacing: 0.04em;
    color: #93C5FD;
    text-transform: uppercase;
    margin-bottom: 2px;
}

/* Sol Menüde Gerçek 4x4 Matris Giriş Çerçevesi */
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

/* Etkileşimli Denklem Şeridi Kapsayıcısı */
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .eq-strip-marker) {
    background: rgba(7, 12, 24, 0.88);
    border: 1px solid rgba(148, 163, 184, 0.24);
    border-radius: 16px;
    padding: 16px 14px;
    margin: 8px 0 12px 0;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .eq-strip-marker) > [data-testid="stHorizontalBlock"] {
    align-items: center !important;
}

/* Doğrudan Tıklanabilir 4x4 Matris Kartı */
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) {
    background: linear-gradient(160deg, #13203A 0%, #0D1629 100%);
    border: 1px solid rgba(148, 163, 184, 0.28);
    border-top: 3.5px solid #22D3EE;
    border-radius: 14px;
    padding: 10px 12px 12px 12px;
    gap: 5px !important;
    box-shadow: 0 8px 20px rgba(0, 0, 0, 0.3);
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-sky) { border-top-color: #38BDF8; }
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-amber) { border-top-color: #FBBF24; }
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-emerald) { border-top-color: #34D399; }
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-indigo) { border-top-color: #A78BFA; }
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-rose) { border-top-color: #FB7185; }
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-cyan) { border-top-color: #22D3EE; }

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) [data-testid="stHorizontalBlock"] {
    display: grid !important;
    grid-template-columns: repeat(4, minmax(0, 1fr)) !important;
    gap: 5px !important;
    padding: 0 6px !important;
    border-left: 3px solid rgba(56, 189, 248, 0.65);
    border-right: 3px solid rgba(56, 189, 248, 0.65);
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-amber) [data-testid="stHorizontalBlock"] {
    border-left-color: #FBBF24; border-right-color: #FBBF24;
}
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-emerald) [data-testid="stHorizontalBlock"] {
    border-left-color: #34D399; border-right-color: #34D399;
}
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-indigo) [data-testid="stHorizontalBlock"] {
    border-left-color: #A78BFA; border-right-color: #A78BFA;
}
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-acc-rose) [data-testid="stHorizontalBlock"] {
    border-left-color: #FB7185; border-right-color: #FB7185;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) [data-testid="stColumn"] {
    width: 100% !important;
    min-width: 0 !important;
    flex: unset !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) .stButton > button {
    width: 100% !important;
    min-height: 36px !important;
    height: 36px !important;
    padding: 2px 0 !important;
    border-radius: 7px !important;
    font-family: 'JetBrains Mono', monospace !important;
    font-size: 0.9rem !important;
    font-weight: 800 !important;
    line-height: 1 !important;
    box-shadow: none !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) .stButton > button[kind="secondary"] {
    background: rgba(15, 23, 42, 0.94) !important;
    color: #F1F5F9 !important;
    border: 1px solid rgba(148, 163, 184, 0.25) !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) .stButton > button[kind="secondary"] p {
    color: #F1F5F9 !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) .stButton > button[kind="secondary"]:hover {
    background: rgba(34, 211, 238, 0.18) !important;
    border-color: #22D3EE !important;
    color: #FFFFFF !important;
    transform: translateY(-1px);
}

/* Aktif tıklanan hücre vurgusu: Yüksek kontrastlı koyu okyanus + net beyaz yazı + parlak kenarlık */
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) .stButton > button[kind="primary"] {
    background: linear-gradient(145deg, #0C4A6E 0%, #0E7490 100%) !important;
    color: #FFFFFF !important;
    border: 2px solid #22D3EE !important;
    box-shadow: 0 0 12px rgba(34, 211, 238, 0.55) !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) .stButton > button[kind="primary"] p,
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) .stButton > button[kind="primary"] span {
    color: #FFFFFF !important;
    font-weight: 900 !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-hi-rose) .stButton > button[kind="primary"] {
    background: rgba(159, 18, 57, 0.72) !important;
    color: #FFFFFF !important;
    border: 2px solid #FB7185 !important;
    box-shadow: 0 0 10px rgba(251, 113, 133, 0.45) !important;
}

[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-hi-emerald) .stButton > button[kind="primary"] {
    background: rgba(6, 95, 70, 0.78) !important;
    color: #FFFFFF !important;
    border: 2px solid #34D399 !important;
    box-shadow: 0 0 10px rgba(52, 211, 153, 0.45) !important;
}

.cmat-hdr {
    text-align: center;
    margin-bottom: 4px;
}

.eq-op-mid {
    text-align: center;
    font-size: 1.9rem;
    font-weight: 800;
    color: #67E8F9;
    font-family: 'JetBrains Mono', monospace;
    padding: 4px 0;
}

.click-hint {
    font-size: 0.84rem;
    color: #93C5FD;
    font-weight: 600;
    margin: 4px 0 6px 2px;
}

.stTextInput input, .stTextArea textarea {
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
    border-radius: 12px !important;
    font-weight: 700 !important;
    font-size: 0.9rem !important;
    padding: 0.62rem 0.9rem !important;
    transition: transform 0.18s ease, box-shadow 0.18s ease, border-color 0.18s ease !important;
}

.stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #0891B2 0%, #2563EB 54%, #4F46E5 100%) !important;
    color: #FFFFFF !important;
    border: 1.5px solid rgba(103, 232, 249, 0.75) !important;
    box-shadow: 0 6px 20px rgba(14, 165, 233, 0.34) !important;
}

.stButton > button[kind="primary"]:hover {
    transform: translateY(-2px);
    box-shadow: 0 10px 26px rgba(6, 182, 212, 0.48) !important;
    border-color: #A5F3FC !important;
}

.stButton > button[kind="secondary"] {
    background: linear-gradient(145deg, #15223B 0%, #0E172A 100%) !important;
    color: #E2E8F0 !important;
    border: 1.5px solid rgba(148, 163, 184, 0.3) !important;
}

.stButton > button[kind="secondary"]:hover {
    transform: translateY(-2px);
    background: linear-gradient(145deg, #1E3258 0%, #142340 100%) !important;
    border-color: #38BDF8 !important;
    color: #FFFFFF !important;
}

[data-testid="stMetric"] {
    background: linear-gradient(150deg, rgba(17, 28, 51, 0.96), rgba(11, 18, 34, 0.94));
    border: 1px solid rgba(56, 189, 248, 0.26);
    border-radius: 15px;
    padding: 16px 20px;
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
    margin-bottom: 14px;
    box-shadow: 0 12px 30px rgba(0, 0, 0, 0.38);
}

.hero-title {
    font-size: 1.9rem;
    font-weight: 800;
    letter-spacing: -0.025em;
    background: linear-gradient(90deg, #FFFFFF 0%, #67E8F9 52%, #C7D2FE 100%);
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
    margin: 0 0 6px 0;
}

.hero-sub { color: #E2E8F0; font-size: 0.95rem; margin: 0 0 14px 0; line-height: 1.55; }
.badge-row { display: flex; flex-wrap: wrap; gap: 8px; }

.pill {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 5px 12px; border-radius: 999px;
    font-size: 0.78rem; font-weight: 700; font-family: 'JetBrains Mono', monospace;
}
.pill-cyan { background: rgba(34, 211, 238, 0.16); color: #A5F3FC; border: 1px solid rgba(34, 211, 238, 0.45); }
.pill-amber { background: rgba(251, 191, 36, 0.16); color: #FEF08A; border: 1px solid rgba(251, 191, 36, 0.45); }
.pill-indigo { background: rgba(129, 140, 248, 0.2); color: #E0E7FF; border: 1px solid rgba(129, 140, 248, 0.5); }
.pill-emerald { background: rgba(52, 211, 153, 0.16); color: #A7F3D0; border: 1px solid rgba(52, 211, 153, 0.45); }

.nav-bar-label {
    font-size: 0.78rem; font-weight: 800; letter-spacing: 0.12em;
    text-transform: uppercase; color: #67E8F9; margin: 4px 0 8px 2px;
}

.nav-divider {
    height: 2px;
    background: linear-gradient(90deg, rgba(34, 211, 238, 0.65), rgba(99, 102, 241, 0.45), transparent);
    border-radius: 999px; margin: 10px 0 20px 0;
}

.progress-track {
    width: 100%; height: 7px; background: rgba(30, 41, 59, 0.9);
    border-radius: 999px; overflow: hidden; margin: 8px 0 16px 0;
    border: 1px solid rgba(148, 163, 184, 0.2);
}

.progress-fill {
    height: 100%; background: linear-gradient(90deg, #06B6D4, #3B82F6, #818CF8);
    border-radius: 999px;
}

.step-frame-header {
    display: flex; align-items: center; justify-content: space-between;
    flex-wrap: wrap; gap: 10px;
    background: linear-gradient(95deg, var(--step-bg, rgba(34, 211, 238, 0.16)), rgba(15, 23, 42, 0.95));
    border: 1.5px solid var(--step-color, #22D3EE);
    border-left: 6px solid var(--step-color, #22D3EE);
    border-radius: 14px; padding: 13px 18px; margin: 8px 0 12px 0;
}

.step-badge {
    display: inline-flex; align-items: center; background: var(--step-color, #22D3EE);
    color: #06101D; font-family: 'JetBrains Mono', monospace; font-size: 0.8rem;
    font-weight: 800; padding: 4px 10px; border-radius: 8px; margin-right: 10px;
}

.step-title { font-size: 1.05rem; font-weight: 800; color: #FFFFFF; }
.step-sub { font-size: 0.85rem; color: #CBD5E1; font-weight: 600; }

.step-connector {
    display: flex; align-items: center; justify-content: center; gap: 12px;
    margin: 18px 0 12px 0; font-family: 'JetBrains Mono', monospace; font-size: 0.84rem; font-weight: 700;
}

.step-connector-line {
    flex: 1; height: 1px;
    background: linear-gradient(90deg, transparent, rgba(56, 189, 248, 0.45), transparent);
}

.step-arrow-pill {
    background: rgba(14, 165, 233, 0.14); border: 1px solid rgba(56, 189, 248, 0.45);
    color: #7DD3FC; padding: 4px 14px; border-radius: 999px;
}

.status-box {
    display: flex; align-items: center; gap: 10px; padding: 10px 12px;
    border-radius: 11px; font-size: 0.84rem; font-weight: 700; margin-top: 8px;
}
.status-ok { background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(52, 211, 153, 0.45); color: #A7F3D0; }
.status-err { background: rgba(244, 63, 94, 0.15); border: 1px solid rgba(251, 113, 133, 0.5); color: #FECDD3; }
.dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; animation: statusDot 1.6s ease-in-out infinite; }

.glass-card {
    background: rgba(14, 23, 41, 0.94); border: 1px solid var(--border-soft);
    border-radius: 16px; padding: 16px 20px; margin: 10px 0;
}

.formula-callout {
    background: linear-gradient(95deg, rgba(6, 182, 212, 0.14), rgba(79, 70, 229, 0.09));
    border-left: 4px solid #22D3EE; border-radius: 0 12px 12px 0;
    padding: 13px 16px; margin: 8px 0 12px 0; font-size: 0.94rem;
    color: #F1F5F9; line-height: 1.7;
}

.mono {
    font-family: 'JetBrains Mono', monospace; color: #67E8F9; font-weight: 700;
    background: rgba(8, 51, 68, 0.58); padding: 2px 7px; border-radius: 6px;
}

.flow-line { stroke-dasharray: 8 6; animation: flowDash 1.1s linear infinite; }

/* Statik 4x4 Matris Kartları (A x A^-1 = I4 için) */
.eq-strip {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: center;
    gap: 16px; background: rgba(7, 12, 24, 0.88);
    border: 1px solid rgba(148, 163, 184, 0.24); border-radius: 16px;
    padding: 18px 16px; margin: 10px 0;
}

.eq-op {
    font-size: 1.9rem; font-weight: 800; color: #67E8F9;
    font-family: 'JetBrains Mono', monospace; padding: 0 4px;
}

.mat-card {
    background: linear-gradient(160deg, #13203A 0%, #0D1629 100%);
    border: 1px solid rgba(148, 163, 184, 0.28);
    border-top: 3.5px solid var(--mat-accent, #22D3EE);
    border-radius: 14px; padding: 11px 14px 13px 14px; text-align: center;
    box-shadow: 0 8px 20px rgba(0, 0, 0, 0.3);
}

.mat-src {
    display: inline-block; font-size: 0.72rem; font-weight: 800;
    color: var(--mat-accent, #22D3EE); background: rgba(15, 23, 42, 0.88);
    border: 1px solid var(--mat-accent, #22D3EE); border-radius: 999px;
    padding: 2px 10px; margin-bottom: 5px;
}

.mat-title { font-size: 0.9rem; font-weight: 800; color: #F8FAFC; margin-bottom: 6px; }

.mat4-grid {
    display: inline-grid; grid-template-columns: repeat(4, 46px); gap: 5px;
    padding: 7px 9px; border-left: 3px solid var(--mat-accent, #22D3EE);
    border-right: 3px solid var(--mat-accent, #22D3EE);
    border-radius: 8px; background: rgba(2, 6, 23, 0.68);
}

.mat-cell {
    background: rgba(30, 41, 59, 0.92); color: #FFFFFF;
    font-family: 'JetBrains Mono', monospace; font-size: 0.9rem; font-weight: 800;
    padding: 6px 2px; border-radius: 6px; border: 1px solid rgba(148, 163, 184, 0.22);
}

/* Alt Alta Hizalı 8-Bit XOR Büyüteç Kutusu */
.zoom-box {
    background: linear-gradient(155deg, #101C34 0%, #091224 100%);
    border: 1.5px solid var(--zc, #22D3EE); border-radius: 15px;
    padding: 16px 20px; margin: 10px 0 14px 0;
}

.zoom-title { font-size: 0.98rem; font-weight: 800; color: #FFFFFF; margin-bottom: 6px; }
.zoom-rule { font-size: 0.85rem; color: #CBD5E1; margin-bottom: 12px; }

.xor-stack {
    display: flex; flex-direction: column; gap: 8px;
    background: rgba(5, 10, 20, 0.78); border: 1px solid rgba(148, 163, 184, 0.22);
    border-radius: 12px; padding: 14px 16px;
    font-family: 'JetBrains Mono', monospace;
}

.xor-row {
    display: flex; flex-wrap: wrap; align-items: center;
    justify-content: space-between; gap: 10px;
}

.xor-meta { display: flex; align-items: center; gap: 10px; min-width: 235px; }
.xor-lbl { font-size: 0.84rem; font-weight: 800; color: #E2E8F0; min-width: 145px; }
.xor-val { font-size: 0.88rem; font-weight: 800; }
.bit-row { display: inline-flex; gap: 5px; }

.bb {
    width: 32px; height: 32px; display: inline-flex; align-items: center; justify-content: center;
    border-radius: 7px; font-size: 0.94rem; font-weight: 800;
}
.bb-in { background: rgba(56, 189, 248, 0.2); color: #BAE6FD; border: 1px solid rgba(56, 189, 248, 0.5); }
.bb-key { background: rgba(251, 191, 36, 0.2); color: #FEF08A; border: 1px solid rgba(251, 191, 36, 0.5); }
.bb-out { background: rgba(16, 185, 129, 0.26); color: #A7F3D0; border: 1.5px solid #34D399; }

.xor-divider {
    height: 2px;
    background: linear-gradient(90deg, rgba(148, 163, 184, 0.25), rgba(52, 211, 153, 0.75));
    margin: 2px 0;
}

/* LFSR Çapraz Renk Eşleşmeli Yazmaç Şeridi */
.lfsr-card {
    background: rgba(8, 14, 27, 0.92); border: 1px solid rgba(56, 189, 248, 0.3);
    border-radius: 16px; padding: 16px 18px; margin: 10px 0;
}

.lfsr-stage-lbl {
    font-size: 0.8rem; font-weight: 800; letter-spacing: 0.04em;
    color: #93C5FD; margin-bottom: 7px; text-transform: uppercase;
}

.reg-strip {
    display: grid; grid-template-columns: repeat(16, minmax(0, 1fr));
    gap: 5px; margin-bottom: 6px;
}

.diag-arrows {
    display: grid; grid-template-columns: repeat(16, minmax(0, 1fr));
    gap: 5px; margin: 2px 0 8px 0; text-align: center;
    font-family: 'JetBrains Mono', monospace; font-size: 1rem; font-weight: 800;
}

@media (max-width: 960px) {
    .reg-strip { grid-template-columns: repeat(8, minmax(0, 1fr)); }
    .diag-arrows { display: none; }
}
@media (max-width: 520px) {
    .reg-strip { grid-template-columns: repeat(4, minmax(0, 1fr)); }
}

.reg-box {
    border-radius: 8px; padding: 6px 2px; text-align: center;
    font-family: 'JetBrains Mono', monospace;
}
.reg-box-out {
    background: rgba(16, 185, 129, 0.28); border: 2px dashed #10B981;
    box-shadow: 0 0 12px rgba(16, 185, 129, 0.4);
}
.reg-box-new {
    background: rgba(168, 85, 247, 0.28); border: 2px dashed #C084FC;
    box-shadow: 0 0 12px rgba(168, 85, 247, 0.42);
}
.reg-idx { display: block; font-size: 0.62rem; color: #CBD5E1; font-weight: 700; margin-bottom: 2px; }
.reg-hex { font-size: 0.88rem; font-weight: 800; }

.shift-note {
    text-align: center; background: rgba(251, 191, 36, 0.11);
    border: 1px dashed rgba(251, 191, 36, 0.45); color: #FEF08A;
    border-radius: 10px; padding: 7px 12px; margin: 6px 0 10px 0;
    font-size: 0.83rem; font-weight: 700;
}

.filter-cards {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px; margin-top: 12px;
}

.fstep {
    background: rgba(15, 23, 42, 0.94); border: 1.5px solid var(--fc, #38BDF8);
    border-radius: 12px; padding: 11px 14px; text-align: center;
}
.fstep-lbl { font-size: 0.76rem; font-weight: 800; color: var(--fc, #38BDF8); margin-bottom: 4px; text-transform: uppercase; }
.fstep-main { font-family: 'JetBrains Mono', monospace; font-size: 0.96rem; font-weight: 800; color: #FFFFFF; }
.fstep-sub { font-size: 0.78rem; color: #CBD5E1; margin-top: 3px; }

/* Şema Lejantı */
.arch-legend {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 8px; margin-top: 12px; padding-top: 10px;
    border-top: 1px solid rgba(148, 163, 184, 0.2);
    font-size: 0.82rem; color: #CBD5E1;
}
.arch-leg-item {
    background: rgba(8, 14, 27, 0.75); border: 1px solid rgba(148, 163, 184, 0.18);
    border-radius: 9px; padding: 7px 10px;
}

/* 16-Byte Blok Görünümü */
.block-strip { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 12px; }
.byte-block { background: #0A1222; border: 1px solid rgba(56, 189, 248, 0.34); border-radius: 12px; padding: 10px 12px; width: 100%; }
.byte-block-lbl { font-size: 0.84rem; font-weight: 800; color: #93C5FD; margin-bottom: 8px; }
.byte-grid16 { display: grid; grid-template-columns: repeat(auto-fit, minmax(92px, 1fr)); gap: 6px; }
.b-chip {
    font-family: 'JetBrains Mono', monospace; font-size: 0.8rem; font-weight: 700;
    padding: 5px 7px; border-radius: 7px; background: #172554; color: #E0F2FE;
    border: 1px solid rgba(56, 189, 248, 0.45); text-align: center;
}
.b-chip-pad { background: #451A03; color: #FEF08A; border: 1px solid rgba(251, 191, 36, 0.6); }

.pro-table-wrap { overflow-x: auto; border-radius: 13px; border: 1px solid rgba(148, 163, 184, 0.26); background: #0A1222; margin: 10px 0; }
.pro-table { width: 100%; border-collapse: collapse; font-size: 0.9rem; font-family: 'JetBrains Mono', monospace; }
.pro-table th { background: #14223E; color: #BAE6FD; padding: 10px 8px; text-align: center; font-weight: 800; border-bottom: 1.5px solid rgba(56, 189, 248, 0.28); }
.pro-table td { padding: 8px 6px; text-align: center; color: #F1F5F9; border-bottom: 1px solid rgba(148, 163, 184, 0.12); }
.pro-table tr:hover td { background: rgba(34, 211, 238, 0.09); }
.pro-table tr.row-hi td { background: rgba(34, 211, 238, 0.2) !important; color: #FFFFFF !important; font-weight: 800; }

.sbox-table { width: 100%; table-layout: fixed; border-collapse: collapse; font-family: 'JetBrains Mono', monospace; font-size: 0.8rem; text-align: center; background: #080E1B; }
.sbox-table th { background: #152442; color: #CBD5E1; padding: 6px 2px; font-weight: 800; border: 1px solid rgba(148, 163, 184, 0.18); }
.sbox-table td { padding: 5px 2px; color: #CBD5E1; border: 1px solid rgba(148, 163, 184, 0.12); }
.sbox-rc { background: rgba(34, 211, 238, 0.16) !important; color: #FFFFFF !important; font-weight: 700; }
.sbox-hdr-hi { background: rgba(251, 191, 36, 0.34) !important; color: #FEF08A !important; font-weight: 900; }
.sbox-hit { background: #10B981 !important; color: #022C22 !important; font-weight: 900; box-shadow: 0 0 12px rgba(16, 185, 129, 0.85); }

.gf-term-list { display: flex; flex-direction: column; gap: 6px; margin-bottom: 10px; font-family: 'JetBrains Mono', monospace; font-size: 0.86rem; }
.gf-term-row {
    background: rgba(15, 23, 42, 0.9); border-left: 3px solid #FB7185;
    border-radius: 0 8px 8px 0; padding: 7px 11px; color: #F1F5F9;
}
</style>
"""


def render_html(html_str: str) -> None:
    cleaned = "\n".join(line.strip() for line in html_str.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


render_html(CUSTOM_CSS)


# =============================================================================
# GÖRSEL BİLEŞENLER
# =============================================================================

def render_chip_selector(
    baslik: str,
    secenekler: List[Tuple[str, Any]],
    secili_deger: Any,
    on_select: Callable[..., None],
    key_prefix: str,
    extra_args: Tuple[Any, ...] = (),
    per_row: int = 6,
) -> None:
    """
    Açılır menü (selectbox) yerine klavye açmayan ve yazı silinemeyen sabit buton şeridi.
    """
    with st.container():
        render_html('<div class="chip-bar-marker"></div>')
        render_html(f'<div class="chip-bar-title">{baslik}</div>')
        for start in range(0, len(secenekler), per_row):
            grup = secenekler[start : start + per_row]
            cols = st.columns(len(grup), gap="small")
            for idx_in_row, (etiket, deger) in enumerate(grup):
                cols[idx_in_row].button(
                    etiket,
                    key=f"chip_{key_prefix}_{start + idx_in_row}",
                    type="primary" if deger == secili_deger else "secondary",
                    use_container_width=True,
                    on_click=on_select,
                    args=(*extra_args, deger),
                )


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


def render_clickable_mat4_card(
    baslik: str,
    kaynak: str,
    M: Matris4x4,
    accent_name: str,
    accent_hex: str,
    bicim: str,
    card_key: str,
    hi_cell: Optional[Tuple[int, int]] = None,
    hi_row: Optional[int] = None,
    hi_col: Optional[int] = None,
    hi_style: str = "cyan",
    on_click_fn: Callable[[int, int], None] = hucre_sec,
    transpose_click: bool = False,
) -> None:
    """Her hücresi doğrudan tıklanabilen 4x4 matris kartı."""
    hi_cls = f" cmat-hi-{hi_style}" if hi_style in ("rose", "emerald") else ""
    with st.container():
        render_html(f'<div class="cmat-marker cmat-acc-{accent_name}{hi_cls}"></div>')
        render_html(
            f'<div class="cmat-hdr">'
            f'<div class="mat-src" style="--mat-accent:{accent_hex};">{kaynak}</div>'
            f'<div class="mat-title">{baslik}</div>'
            f'</div>'
        )
        for r in range(4):
            cols = st.columns(4, gap="small")
            for c in range(4):
                v = M[r][c]
                txt = f"{v:02X}" if bicim == "hex" else str(v)
                is_hi = (
                    (hi_cell == (r, c))
                    or (hi_row is not None and r == hi_row)
                    or (hi_col is not None and c == hi_col)
                )
                target_r, target_c = (c, r) if transpose_click else (r, c)
                cols[c].button(
                    txt,
                    key=f"cmat_{card_key}_{r}_{c}",
                    type="primary" if is_hi else "secondary",
                    use_container_width=True,
                    on_click=on_click_fn,
                    args=(target_r, target_c),
                )


def mat4_static_card(baslik: str, kaynak: str, M: Matris4x4, renk: str = "#22D3EE", bicim: str = "hex") -> str:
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


def render_eq_strip_static(ogeler: List[str]) -> None:
    parcalar: List[str] = []
    for o in ogeler:
        if o.startswith("<div"):
            parcalar.append(o)
        else:
            parcalar.append(f'<div class="eq-op">{o}</div>')
    render_html(f'<div class="eq-strip">{"".join(parcalar)}</div>')


def bit_kutulari_html(deger: int, cls: str) -> str:
    b_str = f"{deger:08b}"
    return '<div class="bit-row">' + "".join(f'<span class="bb {cls}">{b}</span>' for b in b_str) + "</div>"


def render_vertical_xor_card(
    baslik: str,
    lbl1: str,
    val1: int,
    lbl2: str,
    val2: int,
    lbl_res: str,
    val_res: int,
    renk: str = "#22D3EE",
    alt_not: str = "",
) -> None:
    not_html = f'<div style="margin-top:10px;font-size:0.84rem;color:#CBD5E1;">{alt_not}</div>' if alt_not else ""
    render_html(f"""
    <div class="zoom-box" style="--zc:{renk};">
    <div class="zoom-title">🔎 {baslik}</div>
    <div class="zoom-rule"><b>XOR Kuralı:</b> Üst üste gelen iki bit <b>aynıysa → 0</b>, <b>farklıysa → 1</b> yazılır.</div>
    <div class="xor-stack">
    <div class="xor-row">
    <div class="xor-meta"><span class="xor-lbl">{lbl1}</span><span class="xor-val" style="color:#7DD3FC;">0x{val1:02X} ({val1})</span></div>
    {bit_kutulari_html(val1, "bb-in")}
    </div>
    <div class="xor-row">
    <div class="xor-meta"><span class="xor-lbl"><b style="color:#FBBF24;">⊕</b> {lbl2}</span><span class="xor-val" style="color:#FDE68A;">0x{val2:02X} ({val2})</span></div>
    {bit_kutulari_html(val2, "bb-key")}
    </div>
    <div class="xor-divider"></div>
    <div class="xor-row">
    <div class="xor-meta"><span class="xor-lbl"><b>=</b> {lbl_res}</span><span class="xor-val" style="color:#6EE7B7;">0x{val_res:02X} ({val_res})</span></div>
    {bit_kutulari_html(val_res, "bb-out")}
    </div>
    </div>
    {not_html}
    </div>
    """)


def render_full_system_schematic(tur_sayisi: int) -> None:
    """
    Sadeleştirilmiş KMH-128 Tam Sistem Mimarisi (Kr altındaki kesikli çerçeve kaldırıldı).
    """
    svg = f"""
    <div class="glass-card" style="padding:16px 18px 14px 18px;">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
    <span style="font-size:1.02rem;font-weight:800;color:#FFFFFF;">📐 KMH-128 Tam Sistem Mimarisi (Anahtar Üreteci + CBC + {tur_sayisi} Tur)</span>
    <span class="pill pill-cyan">Şifre Çözme: Ters Sıra · A⁻¹ · InvSBox</span>
    </div>
    <svg viewBox="0 0 980 400" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family:'Plus Jakarta Sans',sans-serif;">
    <defs>
    <marker id="arrSky" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#38BDF8"/>
    </marker>
    <marker id="arrAmb" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#FBBF24"/>
    </marker>
    <marker id="arrInd" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#A78BFA"/>
    </marker>
    <marker id="arrRose" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#FB7185"/>
    </marker>
    <marker id="arrEm" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#34D399"/>
    </marker>
    </defs>

    <!-- UST BOLUM: 128-BIT FILTRELI LFSR ANAHTAR URETECI -->
    <rect x="20" y="10" width="520" height="174" rx="14" fill="#0B1325" stroke="#FBBF24" stroke-dasharray="6 4" stroke-width="1.4" stroke-opacity="0.72"/>
    <text x="280" y="30" fill="#FEF08A" font-size="11.5" font-weight="800" text-anchor="middle" letter-spacing="0.5">ANAHTAR ÜRETECİ: 128-BİT DOĞRUSAL OLMAYAN FİLTRELİ LFSR</text>

    <!-- Baslangic Anahtari -->
    <rect x="396" y="45" width="124" height="38" rx="9" fill="#2E1065" stroke="#A78BFA" stroke-width="1.6"/>
    <text x="458" y="62" fill="#FFFFFF" font-size="11.5" font-weight="800" text-anchor="middle">σ₀ (128-bit)</text>
    <text x="458" y="76" fill="#DDD6FE" font-size="9.5" font-weight="600" text-anchor="middle">Başlangıç Anahtarı</text>
    <line x1="396" y1="64" x2="346" y2="64" stroke="#A78BFA" stroke-width="2" stroke-dasharray="4 3" marker-end="url(#arrInd)"/>

    <!-- Durum Yazmaci Kutusu -->
    <rect x="224" y="42" width="116" height="44" rx="8" fill="#172554" stroke="#FBBF24" stroke-width="2"/>
    <text x="282" y="63" fill="#FFFFFF" font-size="15" font-weight="800" text-anchor="middle" font-style="italic">σᵣ</text>
    <text x="282" y="79" fill="#BAE6FD" font-size="9.5" font-weight="700" text-anchor="middle">128-bit (B₁..B₁₆)</text>

    <!-- Dikey hat -->
    <line x1="282" y1="86" x2="282" y2="127" stroke="#FBBF24" stroke-width="2" marker-end="url(#arrAmb)"/>
    <circle cx="282" cy="105" r="4" fill="#FBBF24"/>

    <!-- Geri besleme kolu -->
    <line x1="282" y1="105" x2="170" y2="105" stroke="#FBBF24" stroke-width="2" marker-end="url(#arrAmb)"/>
    <circle cx="146" cy="105" r="20" fill="#1E1B4B" stroke="#FBBF24" stroke-width="2"/>
    <text x="146" y="110" fill="#FEF08A" font-size="14" font-weight="800" text-anchor="middle" font-style="italic">fₛ</text>
    <text x="146" y="140" fill="#CBD5E1" font-size="9.5" font-weight="700" text-anchor="middle">x¹²⁸+x²⁹+x²⁷+x²+1</text>

    <polyline points="146,85 146,64 218,64" fill="none" stroke="#FBBF24" stroke-width="2" marker-end="url(#arrAmb)"/>
    <text x="176" y="56" fill="#FEF08A" font-size="12" font-weight="800" text-anchor="middle" font-style="italic">σᵣ₊₁</text>

    <!-- Dogrusal Olmayan Filtre Dairesi -->
    <circle cx="282" cy="150" r="20" fill="#1E1B4B" stroke="#A78BFA" stroke-width="2"/>
    <text x="282" y="155" fill="#FFFFFF" font-size="15" font-weight="800" text-anchor="middle" font-style="italic">f</text>
    <text x="196" y="173" fill="#DDD6FE" font-size="9.5" font-weight="700" text-anchor="middle">SBox(B₁) ⊕ SBox(B₁₆)</text>

    <!-- Tur Anahtari Hatti -->
    <line class="flow-line" x1="282" y1="170" x2="282" y2="236" stroke="#A78BFA" stroke-width="2.2" marker-end="url(#arrInd)"/>
    <rect x="290" y="190" width="76" height="20" rx="5" fill="#1E1B4B" stroke="#A78BFA" stroke-width="1"/>
    <text x="328" y="204" fill="#E0E7FF" font-size="10.5" font-weight="800" text-anchor="middle">Kᵣ (4×4)</text>

    <!-- Son Beyazlatma Anahtar Hatti -->
    <polyline class="flow-line" points="302,150 784,150 784,236" fill="none" stroke="#A78BFA" stroke-width="2.2" marker-end="url(#arrInd)"/>
    <rect x="646" y="138" width="114" height="22" rx="6" fill="#1E1B4B" stroke="#A78BFA" stroke-width="1"/>
    <text x="703" y="153" fill="#E0E7FF" font-size="10.5" font-weight="800" text-anchor="middle">Son Anahtar K{tur_sayisi + 1}</text>

    <!-- ALT BOLUM: CBC ZINCIRLEME VE R TURLU SIFRELEME -->
    <rect x="20" y="238" width="98" height="48" rx="10" fill="#0F172A" stroke="#38BDF8" stroke-width="2"/>
    <text x="69" y="259" fill="#FFFFFF" font-size="13.5" font-weight="800" text-anchor="middle" font-style="italic">Pᵢ</text>
    <text x="69" y="276" fill="#BAE6FD" font-size="9.5" font-weight="700" text-anchor="middle">Açık Blok (128b)</text>
    <line class="flow-line" x1="118" y1="262" x2="146" y2="262" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <!-- CBC XOR Dairesi -->
    <circle cx="168" cy="262" r="18" fill="#172554" stroke="#38BDF8" stroke-width="2"/>
    <text x="168" y="268" fill="#FFFFFF" font-size="18" font-weight="800" text-anchor="middle">⊕</text>
    <text x="168" y="236" fill="#7DD3FC" font-size="9.5" font-weight="800" text-anchor="middle">CBC</text>
    <line class="flow-line" x1="186" y1="262" x2="258" y2="262" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <!-- Tur Basligi -->
    <text x="502" y="226" fill="#67E8F9" font-size="11.5" font-weight="800" text-anchor="middle" letter-spacing="0.4">TEKRARLANAN ŞİFRELEME TURU (r = 1 .. {tur_sayisi})</text>

    <!-- 1. Tur Anahtari XOR -->
    <circle cx="282" cy="262" r="18" fill="#2E1065" stroke="#A78BFA" stroke-width="2"/>
    <text x="282" y="268" fill="#FFFFFF" font-size="18" font-weight="800" text-anchor="middle">⊕</text>
    <line class="flow-line" x1="300" y1="262" x2="342" y2="262" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <!-- 2. AES S-Kutusu -->
    <rect x="348" y="240" width="114" height="44" rx="9" fill="#064E3B" stroke="#34D399" stroke-width="2"/>
    <text x="405" y="260" fill="#FFFFFF" font-size="12.5" font-weight="800" text-anchor="middle">AES S-Kutusu</text>
    <text x="405" y="275" fill="#A7F3D0" font-size="9.5" font-weight="600" text-anchor="middle">Karıştırma (S)</text>
    <line class="flow-line" x1="462" y1="262" x2="504" y2="262" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <!-- 3. GF(2^8) Hill + Transpoz -->
    <rect x="510" y="240" width="144" height="44" rx="9" fill="#4C0519" stroke="#FB7185" stroke-width="2"/>
    <text x="582" y="260" fill="#FFFFFF" font-size="12.5" font-weight="800" text-anchor="middle">Hill (A ⊗ S)ᵀ</text>
    <text x="582" y="275" fill="#FECDD3" font-size="9.5" font-weight="600" text-anchor="middle">GF(2⁸) mod 0x11B</text>

    <!-- Hill Anahtar Matrisi A Girisi -->
    <rect x="524" y="332" width="116" height="28" rx="7" fill="#4C0519" stroke="#FB7185" stroke-width="1.5"/>
    <text x="582" y="350" fill="#FFE4E6" font-size="10.5" font-weight="800" text-anchor="middle">Matris A (4×4)</text>
    <line x1="582" y1="332" x2="582" y2="290" stroke="#FB7185" stroke-width="1.8" marker-end="url(#arrRose)"/>

    <!-- Tur Dongusu -->
    <circle cx="692" cy="262" r="4" fill="#38BDF8"/>
    <polyline points="692,262 692,306 238,306 238,268" fill="none" stroke="#38BDF8" stroke-width="1.8" stroke-dasharray="5 3" marker-end="url(#arrSky)"/>
    <text x="465" y="301" fill="#7DD3FC" font-size="9.8" font-weight="800" text-anchor="middle">r &lt; {tur_sayisi} ise sonraki tura geri dön (r ← r + 1)</text>

    <!-- Son Beyazlatma XOR -->
    <line class="flow-line" x1="654" y1="262" x2="760" y2="262" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>
    <circle cx="784" cy="262" r="18" fill="#083344" stroke="#22D3EE" stroke-width="2.2"/>
    <text x="784" y="268" fill="#FFFFFF" font-size="18" font-weight="800" text-anchor="middle">⊕</text>
    <line class="flow-line" x1="802" y1="262" x2="856" y2="262" stroke="#34D399" stroke-width="2.4" marker-end="url(#arrEm)"/>

    <!-- Sifreli Blok -->
    <rect x="862" y="238" width="102" height="48" rx="10" fill="#064E3B" stroke="#34D399" stroke-width="2.2"/>
    <text x="913" y="259" fill="#FFFFFF" font-size="13.5" font-weight="800" text-anchor="middle" font-style="italic">Cᵢ</text>
    <text x="913" y="276" fill="#A7F3D0" font-size="9.5" font-weight="700" text-anchor="middle">Şifreli Blok (128b)</text>

    <!-- CBC Geri Besleme Dongusu -->
    <circle cx="828" cy="262" r="4" fill="#34D399"/>
    <polyline points="828,262 828,378 386,378" fill="none" stroke="#34D399" stroke-width="2" marker-end="url(#arrEm)"/>
    <rect x="246" y="360" width="134" height="32" rx="8" fill="#172554" stroke="#34D399" stroke-width="1.8"/>
    <text x="313" y="380" fill="#D1FAE5" font-size="11" font-weight="800" text-anchor="middle">Gecikme: IV / Cᵢ₋₁</text>
    <polyline points="246,376 168,376 168,286" fill="none" stroke="#34D399" stroke-width="2" marker-end="url(#arrEm)"/>
    </svg>

    <div class="arch-legend">
    <div class="arch-leg-item"><b style="color:#FEF08A;">σ₀, σᵣ, fₛ:</b> 128-bit LFSR anahtarı, iç durumu ve ilkel polinom geri beslemesi</div>
    <div class="arch-leg-item"><b style="color:#DDD6FE;">f → Kᵣ:</b> Doğrusal olmayan S-Kutusu filtresiyle üretilen 4×4 tur anahtarları</div>
    <div class="arch-leg-item"><b style="color:#6EE7B7;">IV / Cᵢ₋₁:</b> Her şifreli bloğu bir sonraki açık bloğa bağlayan CBC geri beslemesi</div>
    <div class="arch-leg-item"><b style="color:#FDA4AF;">S ve (A⊗S)ᵀ:</b> AES S-Kutusu karıştırması ve GF(2⁸) üzerinde 4×4 Hill yayılması</div>
    </div>
    </div>
    """
    render_html(svg)


def render_lfsr_native_section(sifreleyici: KMH128, bicim: str) -> None:
    """
    Çapraz renk eşleşmeli kaydırma şeritleri, sabit butonlu tur anahtarı seçicisi
    ve doğrudan tıklanabilir K_r matrisiyle 128-Bit Filtreli LFSR gösterimi.
    """
    toplam_anahtar = len(sifreleyici.tur_anahtarlari)
    if int(st.session_state["lfsr_key_idx"]) >= toplam_anahtar:
        st.session_state["lfsr_key_idx"] = 0
    if int(st.session_state["lfsr_byte_idx"]) >= 16:
        st.session_state["lfsr_byte_idx"] = 0

    render_html("""
    <div class="formula-callout">
    <b>128-Bit Filtreli LFSR Nasıl Çalışır? (3 Basit Adım)</b><br/>
    1. <b>Kaydırma:</b> 128-bitlik yazmaç 16 kutudan (<b>B₁..B₁₆</b>) oluşur. En soldaki <b>B₁</b> dışarı çıkar, <b>aynı renkteki tüm kutular 1 adım sola kayar</b> (B₂→B₁, B₃→B₂, …) ve en sağdaki <b>B₁₆</b>'ya geri besleme polinomundan (<i>x₁ ⊕ x₃ ⊕ x₂₈ ⊕ x₃₀</i>) yeni 8 bit girer.<br/>
    2. <b>S-Kutusu Filtresi:</b> Doğrusallığı kırmak için dışarı çıkan <b>B₁</b> ile en sağa yeni giren <b>B₁₆</b> ayrı ayrı AES S-Kutusundan geçirilir.<br/>
    3. <b>XOR → Anahtar Hücresi:</b> İki S-Kutusu sonucu XOR'lanarak sağdaki tur anahtarı matrisine yazılır.
    </div>
    """)

    k_idx = int(st.session_state["lfsr_key_idx"])
    key_opts = [
        (f"K{i + 1} (Son)" if i == sifreleyici.tur_sayisi else f"K{i + 1}", i)
        for i in range(toplam_anahtar)
    ]
    render_chip_selector(
        baslik="İncelenecek Tur Anahtarı (Hücre değiştirmek için aşağıdaki K matrisine tıkla)",
        secenekler=key_opts,
        secili_deger=k_idx,
        on_select=lfsr_anahtar_sec,
        key_prefix="lfsr_k",
        per_row=6,
    )

    b_idx = int(st.session_state["lfsr_byte_idx"])
    r_pos, c_pos = divmod(b_idx, 4)
    k_ad = f"K{k_idx + 1} (Son)" if k_idx == sifreleyici.tur_sayisi else f"K{k_idx + 1}"

    rec = sifreleyici.anahtar_uretim_izi[k_idx][b_idx]
    onc_hex = str(rec["onceki_durum"])
    son_hex = str(rec["sonraki_durum"])
    ham_b = int(rec["ham_byte"])
    sag_b = int(rec["sag_byte"])
    s_ham = int(rec["sbox_ham"])
    s_sag = int(rec["sbox_sag"])
    k_val = int(rec["anahtar_byte"])

    # 1. ÖNCEKİ YAZMAÇ: B1 yeşil (dışarı çıkar), B2..B16 -> SHIFT_PALETTE[0..14]
    onc_boxes_list: List[str] = []
    for i in range(16):
        hx_byte = onc_hex[2 * i : 2 * i + 2]
        if i == 0:
            onc_boxes_list.append(
                f'<div class="reg-box reg-box-out">'
                f'<span class="reg-idx" style="color:#6EE7B7;">B1·ÇIKAR</span>'
                f'<span class="reg-hex" style="color:#FFFFFF;">{hx_byte}</span></div>'
            )
        else:
            bdr, bg, txt_c = SHIFT_PALETTE[i - 1]
            onc_boxes_list.append(
                f'<div class="reg-box" style="border:1.5px solid {bdr};background:{bg};">'
                f'<span class="reg-idx">B{i + 1}</span>'
                f'<span class="reg-hex" style="color:{txt_c};">{hx_byte}</span></div>'
            )

    arrow_cells: List[str] = ['<div style="color:#34D399;">⬇</div>']
    for i in range(15):
        bdr, _, _ = SHIFT_PALETTE[i]
        arrow_cells.append(f'<div style="color:{bdr};">↙</div>')

    # 2. SONRAKİ YAZMAÇ: B1..B15 -> SHIFT_PALETTE[0..14], B16 mor (yeni girer)
    son_boxes_list: List[str] = []
    for i in range(16):
        hx_byte = son_hex[2 * i : 2 * i + 2]
        if i == 15:
            son_boxes_list.append(
                f'<div class="reg-box reg-box-new">'
                f'<span class="reg-idx" style="color:#E9D5FF;">B16·YENİ</span>'
                f'<span class="reg-hex" style="color:#FFFFFF;">{hx_byte}</span></div>'
            )
        else:
            bdr, bg, txt_c = SHIFT_PALETTE[i]
            son_boxes_list.append(
                f'<div class="reg-box" style="border:1.5px solid {bdr};background:{bg};">'
                f'<span class="reg-idx">B{i + 1}</span>'
                f'<span class="reg-hex" style="color:{txt_c};">{hx_byte}</span></div>'
            )

    render_html(f"""
    <div class="lfsr-card">
    <div class="lfsr-stage-lbl">1) Kaydırmadan Önceki 128-Bit Yazmaç — <span style="color:#6EE7B7;">B₁ = 0x{ham_b:02X} Dışarı Çıkar</span></div>
    <div class="reg-strip">{"".join(onc_boxes_list)}</div>
    <div class="diag-arrows">{"".join(arrow_cells)}</div>
    <div class="shift-note">Aynı renkteki kutular 1 birim sola kayar (B₂ → B₁, …, B₁₆ → B₁₅) · Sağdaki B₁₆'ya geri beslemeden yeni 0x{sag_b:02X} girer</div>
    <div class="lfsr-stage-lbl">2) Kaydırmadan Sonraki 128-Bit Yazmaç — <span style="color:#E9D5FF;">Yeni B₁₆ = 0x{sag_b:02X}</span></div>
    <div class="reg-strip">{"".join(son_boxes_list)}</div>
    <div class="filter-cards">
    <div class="fstep" style="--fc:#34D399;">
    <div class="fstep-lbl">Dışarı Çıkan B₁ → AES S-Kutusu</div>
    <div class="fstep-main">SBox(0x{ham_b:02X}) = 0x{s_ham:02X}</div>
    <div class="fstep-sub">Ondalık: {ham_b} → {s_ham}</div>
    </div>
    <div class="fstep" style="--fc:#C084FC;">
    <div class="fstep-lbl">Yeni En Sağ B₁₆ → AES S-Kutusu</div>
    <div class="fstep-main">SBox(0x{sag_b:02X}) = 0x{s_sag:02X}</div>
    <div class="fstep-sub">Ondalık: {sag_b} → {s_sag}</div>
    </div>
    <div class="fstep" style="--fc:#22D3EE;">
    <div class="fstep-lbl">Filtre Sonucu → {k_ad}({r_pos},{c_pos})</div>
    <div class="fstep-main">0x{s_ham:02X} ⊕ 0x{s_sag:02X} = 0x{k_val:02X}</div>
    <div class="fstep-sub">Ondalık: {k_val}</div>
    </div>
    </div>
    </div>
    """)

    col_xor, col_mat = st.columns([1.65, 1], gap="medium")
    with col_xor:
        render_vertical_xor_card(
            baslik=f"{k_ad}({r_pos},{c_pos}) Hücresinin Alt Alta 8-Bit XOR Hesabı",
            lbl1=f"SBox(B₁: 0x{ham_b:02X})",
            val1=s_ham,
            lbl2=f"SBox(B₁₆: 0x{sag_b:02X})",
            val2=s_sag,
            lbl_res=f"{k_ad}({r_pos},{c_pos})",
            val_res=k_val,
            renk="#FBBF24",
            alt_not=f"Sağdaki <b>{k_ad}</b> matrisinde herhangi bir hücreye tıklayarak o hücrenin LFSR kaydırmasını anında inceleyebilirsin.",
        )
    with col_mat:
        render_clickable_mat4_card(
            baslik=f"{k_ad} Anahtar Matrisi",
            kaynak="Hücreye Tıkla ve İncele",
            M=sifreleyici.tur_anahtarlari[k_idx],
            accent_name="indigo",
            accent_hex="#A78BFA",
            bicim=bicim,
            card_key=f"lfsr_k_{k_idx}",
            hi_cell=(r_pos, c_pos),
            on_click_fn=lfsr_hucre_sec,
        )

    with st.expander(f"📋 {k_ad} Anahtarının Tüm 16 Byte Üretim Tablosunu Göster", expanded=False):
        satirlar: List[str] = []
        for idx, b in enumerate(sifreleyici.anahtar_uretim_izi[k_idx]):
            tr_cls = ' class="row-hi"' if idx == b_idx else ""
            satirlar.append(
                f"<tr{tr_cls}>"
                f"<td>({idx // 4},{idx % 4})</td>"
                f"<td>{b['ham_bitler']}</td>"
                f"<td style='color:#6EE7B7;'>0x{b['ham_byte']:02X}</td>"
                f"<td style='color:#6EE7B7;font-weight:800;'>0x{b['sbox_ham']:02X}</td>"
                f"<td style='color:#DDD6FE;'>0x{b['sag_byte']:02X}</td>"
                f"<td style='color:#DDD6FE;font-weight:800;'>0x{b['sbox_sag']:02X}</td>"
                f"<td style='color:#67E8F9;font-weight:800;'>0x{b['anahtar_byte']:02X} ({b['anahtar_byte']})</td>"
                f"</tr>"
            )
        render_html(f"""
        <div class="pro-table-wrap">
        <table class="pro-table">
        <thead>
        <tr>
        <th>Hücre</th><th>Dışarı Çıkan 8 Bit</th><th>B₁ (Çıktı)</th><th>SBox(B₁)</th><th>B₁₆ (Yeni)</th><th>SBox(B₁₆)</th><th>Anahtar k</th>
        </tr>
        </thead>
        <tbody>{"".join(satirlar)}</tbody>
        </table>
        </div>
        """)


def render_journey_native(
    yon: str,
    b_iz: Dict[str, Any],
    sifreleyici: KMH128,
    bicim: str,
    cozulen_metin: str = "",
    dogrulandi: bool = False,
) -> None:
    """
    Sabit butonlu tur seçicisi ve doğrudan tıklanabilir 4×4 matrislerle
    Şifreleme / Şifre Çözme ekranı (klavye açılmaz).
    """
    blok_no = int(b_iz["blok_no"])
    tur_sayisi = sifreleyici.tur_sayisi
    toplam_asama = tur_sayisi + 2
    s_key = f"{yon}_stage_idx"
    sub_key = f"{yon}_sub_idx"

    if int(st.session_state[s_key]) >= toplam_asama:
        st.session_state[s_key] = 0
        st.session_state[sub_key] = 0

    onc_cbc_ad = "IV (Başlangıç Vektörü)" if blok_no == 1 else f"Önceki Şifreli Blok C{blok_no - 1}"

    if yon == "enc":
        stage_labels = ["CBC"] + [f"Tur {t}" for t in range(1, tur_sayisi + 1)] + [f"Son K{tur_sayisi + 1}"]
    else:
        stage_labels = [f"Son K{tur_sayisi + 1}"] + [f"Ters {t}" for t in range(tur_sayisi, 0, -1)] + ["CBC Tersi"]

    s_idx = int(st.session_state[s_key])
    render_chip_selector(
        baslik="İncelenecek Aşama / Tur",
        secenekler=[(lbl, i) for i, lbl in enumerate(stage_labels)],
        secili_deger=s_idx,
        on_select=journey_asama_sec,
        key_prefix=f"stage_{yon}",
        extra_args=(yon,),
        per_row=6,
    )

    sub_idx = int(st.session_state[sub_key])
    hr = int(st.session_state["inspect_r"])
    hc = int(st.session_state["inspect_c"])

    if 1 <= s_idx <= tur_sayisi:
        if yon == "enc":
            sub_adlar = [
                f"1️⃣  LFSR Anahtarı (⊕ K{s_idx})",
                "2️⃣  AES S-Kutusu",
                "3️⃣  GF(2⁸) Hill + Transpoz",
            ]
        else:
            gercek_tur = tur_sayisi - s_idx + 1
            sub_adlar = [
                "1️⃣  Transpoz + Ters Hill (A⁻¹)",
                "2️⃣  Ters AES S-Kutusu",
                f"3️⃣  LFSR Anahtarı (⊕ K{gercek_tur})",
            ]
        scols = st.columns(3, gap="small")
        for idx_sub, lbl in enumerate(sub_adlar):
            scols[idx_sub].button(
                lbl,
                type="primary" if sub_idx == idx_sub else "secondary",
                use_container_width=True,
                on_click=journey_sub_sec,
                args=(yon, idx_sub),
                key=f"sub_{yon}_{idx_sub}",
            )

    render_html('<div class="click-hint">💡 Açık hesabını görmek için aşağıdaki matrislerde istediğin hücrenin üzerine doğrudan tıkla.</div>')

    if yon == "enc":
        s_iz = b_iz["sifreleme_izi"]

        if s_idx == 0:
            render_step_header(
                "BAŞLANGIÇ · CBC",
                f"Blok {blok_no} ile {onc_cbc_ad} XOR İşlemi",
                "Aynı blokların farklı şifrelenmesini sağlar",
                "#38BDF8",
                "rgba(56,189,248,0.16)",
            )
            M1, M2, M3 = b_iz["acik_matris"], b_iz["cbc_onceki"], s_iz["giris"]
            with st.container():
                render_html('<div class="eq-strip-marker"></div>')
                c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                with c1:
                    render_clickable_mat4_card(f"Açık Blok P{blok_no}", "Metinden Geldi", M1, "sky", "#38BDF8", bicim, "enc_cbc_1", hi_cell=(hr, hc))
                with op1:
                    render_html('<div class="eq-op-mid">⊕</div>')
                with c2:
                    render_clickable_mat4_card(onc_cbc_ad, "CBC Vektörü", M2, "amber", "#FBBF24", bicim, "enc_cbc_2", hi_cell=(hr, hc))
                with op2:
                    render_html('<div class="eq-op-mid">=</div>')
                with c3:
                    render_clickable_mat4_card("Tur 1 Girişi", "Tur 1'e Aktarılır", M3, "emerald", "#34D399", bicim, "enc_cbc_3", hi_cell=(hr, hc))

            render_vertical_xor_card(
                baslik=f"Seçili Hücre ({hr},{hc}) İçin Adım Adım CBC XOR Hesabı",
                lbl1=f"Açık Blok P{blok_no} ({hr},{hc})",
                val1=M1[hr][hc],
                lbl2=f"{onc_cbc_ad} ({hr},{hc})",
                val2=M2[hr][hc],
                lbl_res=f"Tur 1 Girişi ({hr},{hc})",
                val_res=M3[hr][hc],
                renk="#38BDF8",
                alt_not="Aynı işlem 4×4 matristeki diğer 15 hücre için de aynı konumdaki elemanlar arasında yapılır.",
            )

        elif 1 <= s_idx <= tur_sayisi:
            tv = s_iz["turlar"][s_idx - 1]
            tn = int(tv["tur"])

            if sub_idx == 0:
                render_step_header(
                    f"TUR {tn} · ADIM 1 / 3",
                    f"128-Bit Filtreli LFSR Tur Anahtarı K{tn} ile XOR",
                    f"S ← S ⊕ K{tn}",
                    "#A78BFA",
                    "rgba(167,139,250,0.16)",
                )
                M1, M2, M3 = tv["giris"], tv["K"], tv["xor_sonrasi"]
                g_src = "CBC'den Geldi" if tn == 1 else f"Tur {tn - 1}'den Geldi"
                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                    with c1:
                        render_clickable_mat4_card(f"Tur {tn} Girişi", g_src, M1, "sky", "#38BDF8", bicim, f"enc_x1_{tn}", hi_cell=(hr, hc))
                    with op1:
                        render_html('<div class="eq-op-mid">⊕</div>')
                    with c2:
                        render_clickable_mat4_card(f"Anahtar K{tn}", "128-Bit LFSR'den", M2, "indigo", "#A78BFA", bicim, f"enc_x2_{tn}", hi_cell=(hr, hc))
                    with op2:
                        render_html('<div class="eq-op-mid">=</div>')
                    with c3:
                        render_clickable_mat4_card("XOR Sonrası", "Adım 2'ye Gider", M3, "emerald", "#34D399", bicim, f"enc_x3_{tn}", hi_cell=(hr, hc))

                render_vertical_xor_card(
                    baslik=f"Seçili Hücre ({hr},{hc}) İçin Tur {tn} Anahtar XOR Hesabı",
                    lbl1=f"Tur {tn} Girişi ({hr},{hc})",
                    val1=M1[hr][hc],
                    lbl2=f"Anahtar K{tn} ({hr},{hc})",
                    val2=M2[hr][hc],
                    lbl_res=f"XOR Sonrası ({hr},{hc})",
                    val_res=M3[hr][hc],
                    renk="#A78BFA",
                )

            elif sub_idx == 1:
                render_step_header(
                    f"TUR {tn} · ADIM 2 / 3",
                    "AES S-Kutusu (Doğrusal Olmayan Karıştırma)",
                    "Her byte 16×16 standart AES tablosundan değiştirilir",
                    "#34D399",
                    "rgba(52,211,153,0.16)",
                )
                M1, M2 = tv["xor_sonrasi"], tv["sbox_sonrasi"]
                g_val = M1[hr][hc]
                c_val = M2[hr][hc]
                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    _, c1, op1, c2, _ = st.columns([0.35, 1, 0.2, 1, 0.35])
                    with c1:
                        render_clickable_mat4_card("Adım 1 Çıktısı", "XOR Sonrası", M1, "indigo", "#A78BFA", bicim, f"enc_s1_{tn}", hi_cell=(hr, hc))
                    with op1:
                        render_html('<div class="eq-op-mid">➜</div>')
                    with c2:
                        render_clickable_mat4_card("S-Kutusu Çıktısı", "Adım 3'e Gider", M2, "emerald", "#34D399", bicim, f"enc_s2_{tn}", hi_cell=(hr, hc))

                render_html(f"""
                <div class="zoom-box" style="--zc:#34D399;">
                <div class="zoom-title">🔎 Seçili Hücre ({hr},{hc}) İçin AES S-Kutusu Okuması</div>
                <div class="zoom-rule">Byte iki Hex basamağına ayrılır: <b>1. basamak Satır</b>, <b>2. basamak Sütun</b> olarak 16×16 tablodan okunur.</div>
                <div class="formula-callout" style="margin:0;">
                • Girdi: <span class="mono">0x{g_val:02X} ({g_val})</span> → Satır: <span class="mono">{g_val >> 4:X}</span>, Sütun: <span class="mono">{g_val & 0x0F:X}</span><br/>
                • Tablo Kesişimi: <span class="mono">SBox[{g_val >> 4:X}, {g_val & 0x0F:X}] = 0x{c_val:02X} ({c_val})</span>
                </div>
                </div>
                """)
                if st.checkbox(
                    f"16×16 AES S-Kutusu tablosunda ({g_val >> 4:X}, {g_val & 0x0F:X}) kesişimini aç",
                    value=False,
                    key=f"chk_sbox_enc_{tn}_{hr}_{hc}",
                ):
                    render_sbox_highlight_table(g_val)

            else:
                render_step_header(
                    f"TUR {tn} · ADIM 3 / 3",
                    "GF(2⁸) 4×4 Hill Çarpımı ve Transpoz: (A ⊗ S)ᵀ",
                    "İndirgenemez Polinom: x⁸ + x⁴ + x³ + x + 1",
                    "#FB7185",
                    "rgba(251,113,133,0.16)",
                )
                S_in = tv["sbox_sonrasi"]
                H_ham = tv["hill_ham"]
                H_out = tv["hill_sonrasi"]

                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                    with c1:
                        render_clickable_mat4_card("Hill Matrisi A", f"Satır {hr} Vurgulu", sifreleyici.A, "rose", "#FB7185", bicim, f"enc_h1_{tn}", hi_row=hr, hi_style="rose")
                    with op1:
                        render_html('<div class="eq-op-mid">⊗</div>')
                    with c2:
                        render_clickable_mat4_card("S-Kutusu Çıktısı S", f"Sütun {hc} Vurgulu", S_in, "emerald", "#34D399", bicim, f"enc_h2_{tn}", hi_col=hc, hi_style="emerald")
                    with op2:
                        render_html('<div class="eq-op-mid">=</div>')
                    with c3:
                        render_clickable_mat4_card("Çarpım (A ⊗ S)", f"Seçili Hücre ({hr},{hc})", H_ham, "amber", "#FBBF24", bicim, f"enc_h3_{tn}", hi_cell=(hr, hc))

                terimler: List[str] = []
                carpimlar: List[int] = []
                for k in range(4):
                    a_k = sifreleyici.A[hr][k]
                    s_k = S_in[k][hc]
                    p_k = gf_mul(a_k, s_k)
                    carpimlar.append(p_k)
                    terimler.append(
                        f'<div class="gf-term-row">'
                        f'Terim {k + 1}: A[{hr},{k}] ⊗ S[{k},{hc}] = '
                        f'<span style="color:#FDA4AF;font-weight:800;">0x{a_k:02X}</span> ⊗ '
                        f'<span style="color:#6EE7B7;font-weight:800;">0x{s_k:02X}</span> = '
                        f'<span style="color:#FDE68A;font-weight:800;">0x{p_k:02X}</span> '
                        f'(<span style="color:#94A3B8;">{p_k:08b}</span>)'
                        f'</div>'
                    )
                son_val = H_ham[hr][hc]
                tr_not = (
                    f"({hr},{hc}) köşegen hücresi olduğu için transpozda yeri değişmez."
                    if hr == hc
                    else f"Transpoz satır ile sütunu yer değiştirdiği için ({hr},{hc}) hücresi aşağıda <b>({hc},{hr})</b> konumuna geçer."
                )
                render_html(f"""
                <div class="zoom-box" style="--zc:#FB7185;">
                <div class="zoom-title">🔎 (A ⊗ S) Matrisinin ({hr},{hc}) Hücresi GF(2⁸) Açık Hesabı</div>
                <div class="zoom-rule"><b>Kural:</b> A'nın <b>{hr + 1}. satırı</b> ile S'nin <b>{hc + 1}. sütunu</b> GF(2⁸)'de çarpılır ve 4 sonuç birbirleriyle XOR'lanır (GF(2⁸)'de toplama = XOR).</div>
                <div class="gf-term-list">{"".join(terimler)}</div>
                <div class="formula-callout" style="margin:0;">
                • <b>4 Terimin XOR Toplamı:</b> <span class="mono">0x{carpimlar[0]:02X} ⊕ 0x{carpimlar[1]:02X} ⊕ 0x{carpimlar[2]:02X} ⊕ 0x{carpimlar[3]:02X} = 0x{son_val:02X} ({son_val})</span><br/>
                • <b>Transpoz Adımı:</b> {tr_not}
                </div>
                </div>
                """)

                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    _, c1, op1, c2, _ = st.columns([0.35, 1, 0.22, 1, 0.35])
                    with c1:
                        render_clickable_mat4_card("Çarpım (A ⊗ S)", f"Konum ({hr},{hc})", H_ham, "amber", "#FBBF24", bicim, f"enc_ht1_{tn}", hi_cell=(hr, hc))
                    with op1:
                        render_html('<div class="eq-op-mid">ᵀ➜</div>')
                    with c2:
                        render_clickable_mat4_card(
                            f"Tur {tn} Çıktısı (A⊗S)ᵀ",
                            f"Transpoz → ({hc},{hr})",
                            H_out,
                            "cyan",
                            "#22D3EE",
                            bicim,
                            f"enc_ht2_{tn}",
                            hi_cell=(hc, hr),
                            transpose_click=True,
                        )

        else:
            render_step_header(
                "BİTİŞ · SON XOR",
                f"Son Beyazlatma: Tur {tur_sayisi} Çıktısı ⊕ K{tur_sayisi + 1}",
                f"Şifreli Blok C{blok_no} tamamlanır",
                "#22D3EE",
                "rgba(34,211,238,0.18)",
            )
            M1 = s_iz["turlar"][-1]["hill_sonrasi"]
            M2 = s_iz["son_anahtar"]
            M3 = s_iz["cikti"]
            with st.container():
                render_html('<div class="eq-strip-marker"></div>')
                c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                with c1:
                    render_clickable_mat4_card(f"Tur {tur_sayisi} Çıktısı", f"Tur {tur_sayisi}'den Geldi", M1, "rose", "#FB7185", bicim, "enc_fin_1", hi_cell=(hr, hc))
                with op1:
                    render_html('<div class="eq-op-mid">⊕</div>')
                with c2:
                    render_clickable_mat4_card(f"Son Anahtar K{tur_sayisi + 1}", "128-Bit LFSR'den", M2, "indigo", "#A78BFA", bicim, "enc_fin_2", hi_cell=(hr, hc))
                with op2:
                    render_html('<div class="eq-op-mid">=</div>')
                with c3:
                    render_clickable_mat4_card(f"Şifreli Blok C{blok_no}", "Nihai Kapalı Blok", M3, "cyan", "#22D3EE", bicim, "enc_fin_3", hi_cell=(hr, hc))

            render_vertical_xor_card(
                baslik=f"Seçili Hücre ({hr},{hc}) İçin Son Beyazlatma XOR Hesabı",
                lbl1=f"Tur {tur_sayisi} Çıktısı ({hr},{hc})",
                val1=M1[hr][hc],
                lbl2=f"Son Anahtar K{tur_sayisi + 1} ({hr},{hc})",
                val2=M2[hr][hc],
                lbl_res=f"Şifreli Blok C{blok_no} ({hr},{hc})",
                val_res=M3[hr][hc],
                renk="#22D3EE",
            )
            st.success(f"✓ Blok {blok_no} şifrelemesi tamamlandı → Şifreli Hex: **{b_iz['sifreli_blok'].hex().upper()}**")

    else:
        c_iz = b_iz["cozme_izi"]

        if s_idx == 0:
            render_step_header(
                "BAŞLANGIÇ · SON XOR TERSİ",
                f"Şifreli Blok C{blok_no} ile Son Anahtar K{tur_sayisi + 1} XOR Geri Alınır",
                "Şifre çözme sondan başa işler",
                "#22D3EE",
                "rgba(34,211,238,0.16)",
            )
            M1, M2, M3 = c_iz["giris"], c_iz["son_anahtar"], c_iz["son_xor_tersi"]
            with st.container():
                render_html('<div class="eq-strip-marker"></div>')
                c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                with c1:
                    render_clickable_mat4_card(f"Şifreli Blok C{blok_no}", "Şifrelemeden Geldi", M1, "cyan", "#22D3EE", bicim, "dec_st_1", hi_cell=(hr, hc))
                with op1:
                    render_html('<div class="eq-op-mid">⊕</div>')
                with c2:
                    render_clickable_mat4_card(f"Son Anahtar K{tur_sayisi + 1}", "128-Bit LFSR'den", M2, "indigo", "#A78BFA", bicim, "dec_st_2", hi_cell=(hr, hc))
                with op2:
                    render_html('<div class="eq-op-mid">=</div>')
                with c3:
                    render_clickable_mat4_card(f"Ters Tur {tur_sayisi} Girişi", f"Ters Tur {tur_sayisi}'e Gider", M3, "emerald", "#34D399", bicim, "dec_st_3", hi_cell=(hr, hc))

            render_vertical_xor_card(
                baslik=f"Seçili Hücre ({hr},{hc}) İçin Son Beyazlatma Geri Alma Hesabı",
                lbl1=f"Şifreli C{blok_no} ({hr},{hc})",
                val1=M1[hr][hc],
                lbl2=f"Anahtar K{tur_sayisi + 1} ({hr},{hc})",
                val2=M2[hr][hc],
                lbl_res=f"Ters Tur {tur_sayisi} Girişi",
                val_res=M3[hr][hc],
                renk="#22D3EE",
            )

        elif 1 <= s_idx <= tur_sayisi:
            tv = c_iz["turlar"][s_idx - 1]
            tn = int(tv["tur"])

            if sub_idx == 0:
                render_step_header(
                    f"TERS TUR {tn} · ADIM 1 / 3",
                    "Transpoz Geri Alma ve GF(2⁸) Ters Hill: A⁻¹ ⊗ (Sᵀ)",
                    "Hill katmanı A⁻¹ ile geri çözülür",
                    "#FB7185",
                    "rgba(251,113,133,0.16)",
                )
                S_tr = tv["transpoz_sonrasi"]
                H_out = tv["hill_ters_sonrasi"]
                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                    with c1:
                        render_clickable_mat4_card("Ters Matris A⁻¹", f"Satır {hr} Vurgulu", sifreleyici.A_ters, "rose", "#FB7185", bicim, f"dec_h1_{tn}", hi_row=hr, hi_style="rose")
                    with op1:
                        render_html('<div class="eq-op-mid">⊗</div>')
                    with c2:
                        render_clickable_mat4_card("Transpoz Sᵀ", f"Sütun {hc} Vurgulu", S_tr, "sky", "#38BDF8", bicim, f"dec_h2_{tn}", hi_col=hc, hi_style="emerald")
                    with op2:
                        render_html('<div class="eq-op-mid">=</div>')
                    with c3:
                        render_clickable_mat4_card("Ters Hill Çıktısı", f"Hücre ({hr},{hc})", H_out, "emerald", "#34D399", bicim, f"dec_h3_{tn}", hi_cell=(hr, hc))

                terimler = []
                carpimlar = []
                for k in range(4):
                    a_k = sifreleyici.A_ters[hr][k]
                    s_k = S_tr[k][hc]
                    p_k = gf_mul(a_k, s_k)
                    carpimlar.append(p_k)
                    terimler.append(
                        f'<div class="gf-term-row">'
                        f'Terim {k + 1}: A⁻¹[{hr},{k}] ⊗ Sᵀ[{k},{hc}] = '
                        f'<span style="color:#FDA4AF;font-weight:800;">0x{a_k:02X}</span> ⊗ '
                        f'<span style="color:#7DD3FC;font-weight:800;">0x{s_k:02X}</span> = '
                        f'<span style="color:#FDE68A;font-weight:800;">0x{p_k:02X}</span>'
                        f'</div>'
                    )
                son_val = H_out[hr][hc]
                render_html(f"""
                <div class="zoom-box" style="--zc:#FB7185;">
                <div class="zoom-title">🔎 ({hr},{hc}) Hücresi İçin Ters Hill (A⁻¹ ⊗ Sᵀ) Hesabı</div>
                <div class="zoom-rule">Önce giriş matrisinin transpozu (Sᵀ) alınır, sonra A⁻¹'in <b>{hr + 1}. satırı</b> ile Sᵀ'nin <b>{hc + 1}. sütunu</b> GF(2⁸)'de çarpılıp XOR'lanır.</div>
                <div class="gf-term-list">{"".join(terimler)}</div>
                <div class="formula-callout" style="margin:0;">
                • <b>4 Terimin XOR Toplamı:</b> <span class="mono">0x{carpimlar[0]:02X} ⊕ 0x{carpimlar[1]:02X} ⊕ 0x{carpimlar[2]:02X} ⊕ 0x{carpimlar[3]:02X} = 0x{son_val:02X} ({son_val})</span>
                </div>
                </div>
                """)

            elif sub_idx == 1:
                render_step_header(
                    f"TERS TUR {tn} · ADIM 2 / 3",
                    "Ters AES S-Kutusu (InvSBox)",
                    "S-Kutusu dönüşümü birebir geri alınır",
                    "#34D399",
                    "rgba(52,211,153,0.16)",
                )
                M1, M2 = tv["hill_ters_sonrasi"], tv["sbox_ters_sonrasi"]
                g_val = M1[hr][hc]
                c_val = M2[hr][hc]
                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    _, c1, op1, c2, _ = st.columns([0.35, 1, 0.2, 1, 0.35])
                    with c1:
                        render_clickable_mat4_card("Ters Hill Çıktısı", "Ters Adım 1'den", M1, "rose", "#FB7185", bicim, f"dec_s1_{tn}", hi_cell=(hr, hc))
                    with op1:
                        render_html('<div class="eq-op-mid">➜</div>')
                    with c2:
                        render_clickable_mat4_card("Ters S-Kutusu Çıktısı", "Ters Adım 3'e Gider", M2, "emerald", "#34D399", bicim, f"dec_s2_{tn}", hi_cell=(hr, hc))

                render_html(f"""
                <div class="zoom-box" style="--zc:#34D399;">
                <div class="zoom-title">🔎 Seçili Hücre ({hr},{hc}) İçin Ters S-Kutusu Geri Dönüşümü</div>
                <div class="formula-callout" style="margin:0;">
                • Girdi: <span class="mono">0x{g_val:02X} ({g_val})</span> → Ters AES S-Kutusu → <span class="mono">0x{c_val:02X} ({c_val})</span>
                </div>
                </div>
                """)

            else:
                render_step_header(
                    f"TERS TUR {tn} · ADIM 3 / 3",
                    f"LFSR Tur Anahtarı K{tn} ile XOR (Geri Alma)",
                    f"Tur {tn} girişi birebir geri elde edilir",
                    "#A78BFA",
                    "rgba(167,139,250,0.16)",
                )
                M1, M2, M3 = tv["sbox_ters_sonrasi"], tv["K"], tv["xor_ters_sonrasi"]
                dst = "CBC Tersi'ne Gider" if tn == 1 else f"Ters Tur {tn - 1}'e Gider"
                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                    with c1:
                        render_clickable_mat4_card("Ters S-Kutusu", "Ters Adım 2'den", M1, "emerald", "#34D399", bicim, f"dec_x1_{tn}", hi_cell=(hr, hc))
                    with op1:
                        render_html('<div class="eq-op-mid">⊕</div>')
                    with c2:
                        render_clickable_mat4_card(f"Aynı Anahtar K{tn}", "128-Bit LFSR'den", M2, "indigo", "#A78BFA", bicim, f"dec_x2_{tn}", hi_cell=(hr, hc))
                    with op2:
                        render_html('<div class="eq-op-mid">=</div>')
                    with c3:
                        render_clickable_mat4_card(f"Tur {tn} Girişi", dst, M3, "cyan", "#22D3EE", bicim, f"dec_x3_{tn}", hi_cell=(hr, hc))

                render_vertical_xor_card(
                    baslik=f"Seçili Hücre ({hr},{hc}) İçin Tur {tn} Anahtar Geri Alma Hesabı",
                    lbl1=f"Ters S-Kutusu ({hr},{hc})",
                    val1=M1[hr][hc],
                    lbl2=f"Anahtar K{tn} ({hr},{hc})",
                    val2=M2[hr][hc],
                    lbl_res=f"Tur {tn} Girişi ({hr},{hc})",
                    val_res=M3[hr][hc],
                    renk="#A78BFA",
                )

        else:
            render_step_header(
                "BİTİŞ · CBC GERİ ALMA",
                f"Ters Tur 1 Çıktısı ⊕ {onc_cbc_ad} = Orijinal Blok P{blok_no}'",
                "Şifre çözme tamamlandı",
                "#34D399",
                "rgba(52,211,153,0.18)",
            )
            M1, M2, M3 = c_iz["cikti"], b_iz["cbc_onceki"], b_iz["geri_matris"]
            with st.container():
                render_html('<div class="eq-strip-marker"></div>')
                c1, op1, c2, op2, c3 = st.columns([1, 0.14, 1, 0.14, 1])
                with c1:
                    render_clickable_mat4_card("Ters Tur 1 Çıktısı", "Ters Turlardan Geldi", M1, "indigo", "#A78BFA", bicim, "dec_fin_1", hi_cell=(hr, hc))
                with op1:
                    render_html('<div class="eq-op-mid">⊕</div>')
                with c2:
                    render_clickable_mat4_card(onc_cbc_ad, "CBC Vektörü", M2, "amber", "#FBBF24", bicim, "dec_fin_2", hi_cell=(hr, hc))
                with op2:
                    render_html('<div class="eq-op-mid">=</div>')
                with c3:
                    render_clickable_mat4_card(f"Çözülen Blok P{blok_no}'", "Orijinal Veri ✓", M3, "emerald", "#34D399", bicim, "dec_fin_3", hi_cell=(hr, hc))

            render_vertical_xor_card(
                baslik=f"Seçili Hücre ({hr},{hc}) İçin CBC Geri Alma Hesabı",
                lbl1=f"Ters Tur 1 Çıktısı ({hr},{hc})",
                val1=M1[hr][hc],
                lbl2=f"{onc_cbc_ad} ({hr},{hc})",
                val2=M2[hr][hc],
                lbl_res=f"Orijinal P{blok_no}' ({hr},{hc})",
                val_res=M3[hr][hc],
                renk="#34D399",
            )
            if dogrulandi:
                st.success(
                    f"✓ Blok {blok_no} orijinal 128-bit değerlerine birebir geri döndü ve PKCS#7 tamamlaması kaldırıldı → Çözülen Metin: **{cozulen_metin}**"
                )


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
# SAYFA 1: METİN ŞİFRELEME VE ÇÖZME + TAM SİSTEM MİMARİSİ ŞEMASI
# =============================================================================

if aktif_sayfa == "metin":
    render_full_system_schematic(tur_sayisi)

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
            "Matris Gösterimi",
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
            (3, "3️⃣  Şifreleme Adımları"),
            (4, "4️⃣  Şifre Çözme Adımları"),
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
            • <b>Birim Matris Doğrulaması:</b> GF(2⁸) üzerinde <span class="mono">A ⊗ A⁻¹ = I₄</span> sağlandığı hemen aşağıda doğrulanmıştır.
            </div>
            """)
            render_eq_strip_static([
                mat4_static_card("Şifreleme Matrisi A", "Sol Menüdeki Anahtar", sifreleyici.A, "#FB7185", bicim),
                "⊗",
                mat4_static_card("Çözme Matrisi A⁻¹", "GF(2⁸) Gauss-Jordan", sifreleyici.A_ters, "#34D399", bicim),
                "=",
                mat4_static_card("Birim Matris I₄", "Doğrulama (GF2⁸)", hb["dogrulama"], "#22D3EE", "dec"),
            ])

            render_step_connector(f"▼ Bölüm B: 128-Bit Filtreli LFSR ile {tur_sayisi + 1} Adet 4×4 Anahtar Matrisinin Üretimi")

            render_step_header(
                "BÖLÜM B",
                f"128-Bit Doğrusal Olmayan Filtreli LFSR (K₁ .. K{tur_sayisi + 1})",
                "Her tur anahtarı 16 byte = 4×4 matris",
                "#FBBF24",
                "rgba(251,191,36,0.16)",
            )
            render_lfsr_native_section(sifreleyici, bicim)

        elif aktif_asama == 3:
            blok_sayisi = len(iz["bloklar"])
            if blok_sayisi > 1:
                if int(st.session_state.get("enc_blk_sel", 1)) > blok_sayisi:
                    st.session_state["enc_blk_sel"] = 1
                secili_no = int(st.session_state["enc_blk_sel"])
                render_chip_selector(
                    baslik=f"İncelenecek 128-Bit Blok (Toplam {blok_sayisi} Blok)",
                    secenekler=[(f"Blok {b}", b) for b in range(1, blok_sayisi + 1)],
                    secili_deger=secili_no,
                    on_select=blok_sec,
                    key_prefix="enc_blk",
                    extra_args=("enc_blk_sel",),
                    per_row=6,
                )
            else:
                secili_no = 1

            b_iz = iz["bloklar"][secili_no - 1]
            render_journey_native("enc", b_iz, sifreleyici, bicim)

        elif aktif_asama == 4:
            blok_sayisi = len(iz["bloklar"])
            if blok_sayisi > 1:
                if int(st.session_state.get("dec_blk_sel", 1)) > blok_sayisi:
                    st.session_state["dec_blk_sel"] = 1
                secili_no = int(st.session_state["dec_blk_sel"])
                render_chip_selector(
                    baslik=f"Çözülecek 128-Bit Blok (Toplam {blok_sayisi} Blok)",
                    secenekler=[(f"Blok {b}", b) for b in range(1, blok_sayisi + 1)],
                    secili_deger=secili_no,
                    on_select=blok_sec,
                    key_prefix="dec_blk",
                    extra_args=("dec_blk_sel",),
                    per_row=6,
                )
            else:
                secili_no = 1

            b_iz = iz["bloklar"][secili_no - 1]
            cozulen_metin = iz["cozulen_veri"].decode("utf-8")
            dogrulandi = bool(b_iz["eslesti"] and cozulen_metin == iz_metin)

            render_journey_native(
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
