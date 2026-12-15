import html
import json
import secrets
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import streamlit as st
import streamlit.components.v1 as components

from hibrit_sifre import (
    AES_SBOX,
    KMH128,
    VARSAYILAN_HILL_4X4,
    Matris4x4,
    cig_etkisi_blok_testi,
    hill_matris_analiz_mod256,
    rastgele_anahtar_uret,
)
from tema import profesyonel_tema_uygula

st.set_page_config(
    page_title="KMH-128 | Hibrit CBC Kriptosistem Prototipi",
    page_icon="🔐",
    layout="wide",
    initial_sidebar_state="expanded",
)

# =============================================================================
# ÖNBELLEKLİ MOTOR VE ANALİZ FONKSİYONLARI
# =============================================================================

@st.cache_resource(show_spinner=False)
def motor_getir(
    hill_tuple: Tuple[Tuple[int, ...], ...],
    lfsr_hex: str,
    tur_sayisi: int,
) -> KMH128:
    matris: Matris4x4 = [list(satir) for satir in hill_tuple]
    return KMH128(matris, lfsr_hex, tur_sayisi=tur_sayisi)


# =============================================================================
# OTURUM DURUMU VE TEK-TIK KONTROL FONKSİYONLARI
# =============================================================================

DEFAULT_LFSR_HEX = "A3F19C4E7B20D58614E9B3C2705A8D6F"
SABIT_ORNEK_IV_HEX = "101112131415161718191A1B1C1D1E1F"

# 128-bit LFSR kaydırmasında çapraz eşleşen 15 byte için yüksek kontrastlı renk paleti
SHIFT_PALETTE: List[Tuple[str, str, str]] = [
    ("#F87171", "rgba(248,113,113,0.18)", "#FECACA"),
    ("#FB923C", "rgba(251,146,60,0.18)", "#FED7AA"),
    ("#FBBF24", "rgba(251,191,36,0.18)", "#FEF08A"),
    ("#A3E635", "rgba(163,230,53,0.18)", "#D9F99D"),
    ("#2DD4BF", "rgba(45,212,191,0.18)", "#99F6E4"),
    ("#38BDF8", "rgba(56,189,248,0.18)", "#BAE6FD"),
    ("#60A5FA", "rgba(96,165,250,0.18)", "#BFDBFE"),
    ("#818CF8", "rgba(129,140,248,0.18)", "#C7D2FE"),
    ("#E879F9", "rgba(232,121,249,0.18)", "#F5D0FE"),
    ("#F472B6", "rgba(244,114,182,0.18)", "#FBCFE8"),
    ("#FB7185", "rgba(251,113,133,0.18)", "#FECDD3"),
    ("#F59E0B", "rgba(245,158,11,0.18)", "#FDE68A"),
    ("#4ADE80", "rgba(74,222,128,0.18)", "#BBF7D0"),
    ("#22D3EE", "rgba(34,211,238,0.18)", "#A5F3FC"),
    ("#C084FC", "rgba(192,132,252,0.18)", "#E9D5FF"),
]

DEFAULT_STATE: Dict[str, Any] = {
    "aktif_sayfa": "metin",
    "aktif_asama": 1,
    "yukari_kaydir": False,
    "key_lfsr": DEFAULT_LFSR_HEX,
    "key_rounds": 10,
    "enc_ct_out": "",
    "enc_cig_ort": 0.0,
    "enc_cig_p": 0.0,
    "dec_ct_in": "",
    "dec_lfsr_in": DEFAULT_LFSR_HEX,
    "dec_plain_out": "",
    "dec_status": "",
    "dec_msg": "",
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
    "trace_text_val": "Akdeniz Math!",
    "trace_fmt_radio": "Hex (00–FF)",
    "test_rapor": None,
}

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


def trace_text_degisti() -> None:
    st.session_state["trace_text_val"] = str(st.session_state.get("trace_text_widget", ""))


def rastgele_lfsr_yukle() -> None:
    hx = rastgele_anahtar_uret()
    st.session_state["key_lfsr"] = hx
    st.session_state["dec_lfsr_in"] = hx


def dogru_degerleri_yukle() -> None:
    st.session_state["dec_lfsr_in"] = str(st.session_state.get("key_lfsr", DEFAULT_LFSR_HEX)).strip().upper()
    if st.session_state.get("enc_ct_out"):
        st.session_state["dec_ct_in"] = st.session_state["enc_ct_out"]
    st.session_state["dec_status"] = ""
    st.session_state["dec_msg"] = ""


def tek_bit_boz_anahtar() -> None:
    mevcut = str(st.session_state.get("key_lfsr", DEFAULT_LFSR_HEX)).strip().upper()
    if len(mevcut) == 32:
        try:
            bozuk_val = int(mevcut, 16) ^ 1
            if bozuk_val == 0:
                bozuk_val = 2
            st.session_state["dec_lfsr_in"] = f"{bozuk_val:032X}"
            st.session_state["dec_status"] = ""
            st.session_state["dec_msg"] = ""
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


def hex_grupla(hx: str) -> str:
    """32 karakterlik Hex dizisini okunaklı olması için 2'şerli byte gruplarına ayırır."""
    return " ".join(hx[i : i + 2] for i in range(0, len(hx), 2))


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
# ÖZEL CSS — BAŞLIK ÇAKIŞMASIZ, KLAVYESİZ BUTON SEÇİCİLER, YÜKSEK KONTRAST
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

html,
body,
.stApp,
[data-testid="stApp"],
[data-testid="stAppViewContainer"] {
    background: #050914 !important;
    animation: none !important;
    color: var(--text-bright) !important;
    font-family: 'Plus Jakarta Sans', sans-serif !important;
    font-size: 16px !important;
}

[data-testid="stAppViewContainer"]::before {
    content: none !important;
    display: none !important;
}

[data-testid="stMain"],
section.main {
    background-color: #050914 !important;
    background-image:
        radial-gradient(900px circle at 18% 0%, rgba(34, 211, 238, 0.13), transparent 55%),
        radial-gradient(800px circle at 85% 0%, rgba(99, 102, 241, 0.13), transparent 52%),
        linear-gradient(rgba(56, 189, 248, 0.065) 1px, transparent 1px),
        linear-gradient(90deg, rgba(56, 189, 248, 0.065) 1px, transparent 1px) !important;
    background-size:
        100% 700px,
        100% 700px,
        48px 48px,
        48px 48px !important;
    background-repeat:
        no-repeat,
        no-repeat,
        repeat,
        repeat !important;
    background-attachment: local !important;
    animation: none !important;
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

/* Streamlit varsayılan negatif Markdown boşluğunu (çakışmayı) kapat */
[data-testid="stMarkdownContainer"]:has(.chip-bar-title),
[data-testid="stMarkdownContainer"]:has(.cmat-hdr),
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .chip-bar-marker) [data-testid="stMarkdownContainer"],
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .cmat-marker) [data-testid="stMarkdownContainer"] {
    margin-bottom: 0 !important;
}

/* Klavye Açmayan Sabit Buton Seçici Şeridi (Tur / Anahtar / Blok) */
[data-testid="stVerticalBlock"]:has(> [data-testid="stElementContainer"] .chip-bar-marker) {
    background: rgba(8, 14, 27, 0.88);
    border: 1px solid rgba(56, 189, 248, 0.28);
    border-radius: 14px;
    padding: 12px 14px 13px 14px;
    gap: 8px !important;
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
    display: block;
    font-size: 0.82rem;
    font-weight: 800;
    letter-spacing: 0.04em;
    color: #93C5FD;
    text-transform: uppercase;
    line-height: 1.45;
    padding: 2px 0 6px 0;
    margin: 0;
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
    padding: 12px 12px 13px 12px;
    gap: 6px !important;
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

/* Aktif tıklanan hücre vurgusu */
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
    display: block;
    text-align: center;
    padding: 0 0 6px 0;
    margin: 0;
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

.stButton > button, .stDownloadButton > button {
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

.stButton > button[kind="secondary"], .stDownloadButton > button {
    background: linear-gradient(145deg, #15223B 0%, #0E172A 100%) !important;
    color: #E2E8F0 !important;
    border: 1.5px solid rgba(148, 163, 184, 0.3) !important;
}

.stButton > button[kind="secondary"]:hover, .stDownloadButton > button:hover {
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
    font-size: 1.65rem !important;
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
.pill-rose { background: rgba(244, 63, 94, 0.18); color: #FECDD3; border: 1px solid rgba(251, 113, 133, 0.5); }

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
.status-warn { background: rgba(245, 158, 11, 0.16); border: 1px solid rgba(251, 191, 36, 0.55); color: #FEF08A; }
.status-err { background: rgba(244, 63, 94, 0.15); border: 1px solid rgba(251, 113, 133, 0.5); color: #FECDD3; }
.dot { width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; animation: statusDot 1.6s ease-in-out infinite; }

.sb-iv-chip {
    background: rgba(6, 12, 24, 0.85);
    border: 1px solid rgba(251, 191, 36, 0.35);
    border-radius: 9px;
    padding: 7px 9px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    color: #FEF08A;
    word-break: break-all;
    margin: 6px 0 8px 0;
}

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

.warn-callout {
    background: rgba(245, 158, 11, 0.12);
    border-left: 4px solid #FBBF24; border-radius: 0 12px 12px 0;
    padding: 11px 15px; margin: 8px 0 12px 0; font-size: 0.88rem;
    color: #FEF3C7; line-height: 1.6;
}

.mono {
    font-family: 'JetBrains Mono', monospace; color: #67E8F9; font-weight: 700;
    background: rgba(8, 51, 68, 0.58); padding: 2px 7px; border-radius: 6px;
}

/* LFSR Tohum Yolculuk Kartı */
.seed-flow-card {
    background: rgba(9, 15, 29, 0.94);
    border: 1px solid rgba(251, 191, 36, 0.34);
    border-radius: 15px;
    padding: 13px 16px;
    margin: 8px 0 12px 0;
}

.seed-flow-hdr {
    font-size: 0.85rem;
    font-weight: 800;
    color: #FEF08A;
    margin-bottom: 10px;
}

.seed-flow-grid {
    display: grid;
    grid-template-columns: 1fr auto 1fr auto 1fr;
    align-items: center;
    gap: 10px;
}

@media (max-width: 900px) {
    .seed-flow-grid {
        grid-template-columns: 1fr;
    }
    .seed-arrow {
        transform: rotate(90deg);
        margin: -2px 0;
    }
}

.seed-box {
    background: rgba(15, 23, 42, 0.92);
    border: 1.5px solid var(--sc, #38BDF8);
    border-radius: 11px;
    padding: 9px 11px;
}

.seed-lbl {
    font-size: 0.74rem;
    font-weight: 800;
    color: var(--sc, #38BDF8);
    text-transform: uppercase;
    margin-bottom: 4px;
}

.seed-hex {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.77rem;
    font-weight: 700;
    color: #FFFFFF;
    word-spacing: 2px;
    line-height: 1.45;
}

.seed-desc {
    font-size: 0.74rem;
    color: #CBD5E1;
    margin-top: 4px;
}

.seed-arrow {
    text-align: center;
    font-size: 1.25rem;
    font-weight: 800;
    color: #FBBF24;
    font-family: 'JetBrains Mono', monospace;
}

.seed-offset-note {
    margin-top: 9px;
    padding-top: 8px;
    border-top: 1px dashed rgba(148, 163, 184, 0.24);
    font-size: 0.8rem;
    color: #BAE6FD;
    font-family: 'JetBrains Mono', monospace;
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
    padding: 2px 10px; margin-bottom: 6px;
}

.mat-title { font-size: 0.9rem; font-weight: 800; color: #F8FAFC; margin-bottom: 4px; line-height: 1.35; }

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

.filter-cards {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 10px; margin: 4px 0 12px 0;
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
from tema import profesyonel_tema_uygula
profesyonel_tema_uygula()


render_html(CUSTOM_CSS)
def tam_ekran_simgesi_ekle() -> None:
    """Bilgisayar ve mobil için sağ üst köşeye tam ekran simgesi ekler."""
    components.html(
        r"""
        <script>
        (function () {
            const pWin = window.parent;
            const pDoc = pWin.document;
            if (!pDoc || !pDoc.body) return;

            const ICON_ENTER = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="15 3 21 3 21 9"/><polyline points="9 21 3 21 3 15"/><line x1="21" y1="3" x2="14" y2="10"/><line x1="3" y1="21" x2="10" y2="14"/></svg>';
            const ICON_EXIT = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 14 10 14 10 20"/><polyline points="20 10 14 10 14 4"/><line x1="14" y1="10" x2="21" y2="3"/><line x1="3" y1="21" x2="10" y2="14"/></svg>';

            let st = pDoc.getElementById('kmh-fs-style');
            if (!st) {
                st = pDoc.createElement('style');
                st.id = 'kmh-fs-style';
                pDoc.head.appendChild(st);
            }
            st.textContent = `
                #kmh-fs-btn {
                    position: fixed;
                    top: 62px;
                    right: 14px;
                    z-index: 999999;
                    width: 36px;
                    height: 36px;
                    border-radius: 10px;
                    border: 1px solid rgba(148, 163, 184, 0.30);
                    background: rgba(15, 23, 42, 0.72);
                    backdrop-filter: blur(8px);
                    -webkit-backdrop-filter: blur(8px);
                    color: #CBD5E1;
                    display: flex;
                    align-items: center;
                    justify-content: center;
                    cursor: pointer;
                    padding: 0;
                    opacity: 0.72;
                    transition: opacity 0.18s ease, border-color 0.18s ease, color 0.18s ease, transform 0.18s ease, top 0.18s ease;
                    -webkit-tap-highlight-color: transparent;
                }
                #kmh-fs-btn:hover {
                    opacity: 1;
                    color: #67E8F9;
                    border-color: rgba(103, 232, 249, 0.65);
                    transform: scale(1.05);
                }
                body.kmh-fs-active #kmh-fs-btn {
                    top: 12px;
                    background: rgba(8, 145, 178, 0.30);
                    border-color: rgba(103, 232, 249, 0.75);
                    color: #FFFFFF;
                    opacity: 0.88;
                }
                body.kmh-fs-active [data-testid="stHeader"],
                body.kmh-fs-active [data-testid="stToolbar"] {
                    background: transparent !important;
                    pointer-events: none !important;
                    z-index: 999997 !important;
                }
                body.kmh-fs-active [data-testid="stToolbarActions"],
                body.kmh-fs-active [data-testid="stAppDeployButton"],
                body.kmh-fs-active [data-testid="stMainMenu"],
                body.kmh-fs-active [data-testid="stStatusWidget"],
                body.kmh-fs-active [data-testid="stDecoration"],
                body.kmh-fs-active footer {
                    display: none !important;
                }
                body.kmh-fs-active [data-testid="stExpandSidebarButton"],
                body.kmh-fs-active [data-testid="stSidebarCollapsedControl"],
                body.kmh-fs-active [data-testid="collapsedControl"] {
                    display: inline-flex !important;
                    visibility: visible !important;
                    opacity: 1 !important;
                    pointer-events: auto !important;
                    z-index: 999998 !important;
                }
                body.kmh-fs-active [data-testid="stExpandSidebarButton"] *,
                body.kmh-fs-active [data-testid="stSidebarCollapsedControl"] *,
                body.kmh-fs-active [data-testid="collapsedControl"] *,
                body.kmh-fs-active [data-testid="stHeader"] button,
                body.kmh-fs-active [data-testid="stToolbar"] button {
                    pointer-events: auto !important;
                }
                body.kmh-fs-active [data-testid="stSidebar"] {
                    z-index: 999998 !important;
                    pointer-events: auto !important;
                }
                body.kmh-fs-active .block-container {
                    padding-top: 2.4rem !important;
                    max-width: 100% !important;
                }
            `;

            function isNativeFs() {
                return !!(
                    pDoc.fullscreenElement ||
                    pDoc.webkitFullscreenElement ||
                    pDoc.mozFullScreenElement ||
                    pDoc.msFullscreenElement
                );
            }

            function syncBtn(btn) {
                const active = isNativeFs() || pDoc.body.classList.contains('kmh-fs-active');
                btn.innerHTML = active ? ICON_EXIT : ICON_ENTER;
                btn.title = active ? 'Tam ekrandan çık' : 'Tam ekran';
                btn.setAttribute('aria-label', btn.title);
            }

            const oldBtn = pDoc.getElementById('kmh-fs-btn');
            if (oldBtn) oldBtn.remove();

            const btn = pDoc.createElement('button');
            btn.id = 'kmh-fs-btn';
            btn.type = 'button';
            pDoc.body.appendChild(btn);

            btn.addEventListener('click', function (e) {
                e.preventDefault();
                e.stopPropagation();
                const root = pDoc.documentElement;
                const active = isNativeFs() || pDoc.body.classList.contains('kmh-fs-active');

                if (active) {
                    pDoc.body.classList.remove('kmh-fs-active');
                    if (isNativeFs()) {
                        const exitFn =
                            pDoc.exitFullscreen ||
                            pDoc.webkitExitFullscreen ||
                            pDoc.mozCancelFullScreen ||
                            pDoc.msExitFullscreen;
                        if (exitFn) {
                            try { exitFn.call(pDoc); } catch (err) {}
                        }
                    }
                    syncBtn(btn);
                    return;
                }

                pDoc.body.classList.add('kmh-fs-active');
                const reqFn =
                    root.requestFullscreen ||
                    root.webkitRequestFullscreen ||
                    root.mozRequestFullScreen ||
                    root.msRequestFullscreen;
                if (reqFn) {
                    try {
                        const res = reqFn.call(root);
                        if (res && typeof res.catch === 'function') {
                            res.catch(function () {});
                        }
                    } catch (err) {}
                }
                syncBtn(btn);
            });

            const fsEvents = ['fullscreenchange', 'webkitfullscreenchange', 'mozfullscreenchange', 'MSFullscreenChange'];
            if (pWin.__kmhFsListener) {
                fsEvents.forEach(function (ev) {
                    try { pDoc.removeEventListener(ev, pWin.__kmhFsListener); } catch (err) {}
                });
            }
            pWin.__kmhFsListener = function () {
                if (!isNativeFs()) {
                    pDoc.body.classList.remove('kmh-fs-active');
                }
                const liveBtn = pDoc.getElementById('kmh-fs-btn');
                if (liveBtn) syncBtn(liveBtn);
            };
            fsEvents.forEach(function (ev) {
                pDoc.addEventListener(ev, pWin.__kmhFsListener);
            });

            syncBtn(btn);
        })();
        </script>
        """,
        height=0,
    )


tam_ekran_simgesi_ekle()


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
    """Açılır menü yerine klavye açmayan ve yazı silinemeyen sabit buton şeridi."""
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
                    width="stretch",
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
                    width="stretch",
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
    """Sadeleştirilmiş KMH-128 Tam Sistem Mimarisi."""
    svg = f"""
    <div class="glass-card" style="padding:16px 18px 14px 18px;">
    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
    <span style="font-size:1.02rem;font-weight:800;color:#FFFFFF;">📐 KMH-128 Sistem Mimarisi (LFSR + CBC + {tur_sayisi} Tur)</span>
    <div style="display:flex;flex-wrap:wrap;gap:6px;">
    <span class="pill pill-emerald">Kip: CBC</span>
    <span class="pill pill-cyan">Çözme: Ters Sıra · A⁻¹ · InvSBox</span>
    </div>
    </div>
    <svg viewBox="0 0 920 356" width="100%" xmlns="http://www.w3.org/2000/svg" style="font-family:'Plus Jakarta Sans',sans-serif;">
    <defs>
    <marker id="arrSky" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#38BDF8"/>
    </marker>
    <marker id="arrInd" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#A78BFA"/>
    </marker>
    <marker id="arrEm" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">
    <path d="M 0 1 L 10 5 L 0 9 z" fill="#34D399"/>
    </marker>
    </defs>

    <!-- ANAHTAR ÜRETECİ ÇERÇEVESİ -->
    <rect x="196" y="12" width="372" height="108" rx="14" fill="#0B1325" stroke="#FBBF24" stroke-dasharray="6 4" stroke-width="1.4" stroke-opacity="0.72"/>
    <text x="382" y="33" fill="#FEF08A" font-size="11.5" font-weight="800" text-anchor="middle" letter-spacing="0.5">ANAHTAR ÜRETECİ: 128-BİT LFSR</text>

    <rect x="222" y="50" width="136" height="50" rx="10" fill="#172554" stroke="#FBBF24" stroke-width="2"/>
    <text x="290" y="80" fill="#FFFFFF" font-size="14.5" font-weight="800" text-anchor="middle">LFSR</text>

    <rect x="408" y="50" width="136" height="50" rx="10" fill="#2E1065" stroke="#A78BFA" stroke-width="1.8"/>
    <text x="476" y="80" fill="#FFFFFF" font-size="12.5" font-weight="800" text-anchor="middle">LFSR Anahtarı</text>

    <line x1="408" y1="75" x2="365" y2="75" stroke="#A78BFA" stroke-width="2" stroke-dasharray="4 3" marker-end="url(#arrInd)"/>
    <line class="flow-line" x1="290" y1="100" x2="290" y2="180" stroke="#A78BFA" stroke-width="2.2" marker-end="url(#arrInd)"/>

    <!-- ANA ŞİFRELEME HATTI -->
    <rect x="24" y="180" width="116" height="52" rx="10" fill="#0F172A" stroke="#38BDF8" stroke-width="2"/>
    <text x="82" y="202" fill="#FFFFFF" font-size="13.5" font-weight="800" text-anchor="middle" font-style="italic">Pᵢ</text>
    <text x="82" y="219" fill="#BAE6FD" font-size="10" font-weight="700" text-anchor="middle">Açık Blok</text>
    <line class="flow-line" x1="140" y1="206" x2="165" y2="206" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <circle cx="190" cy="206" r="19" fill="#172554" stroke="#38BDF8" stroke-width="2"/>
    <text x="190" y="212" fill="#FFFFFF" font-size="18" font-weight="800" text-anchor="middle">⊕</text>
    <line class="flow-line" x1="209" y1="206" x2="265" y2="206" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <circle cx="290" cy="206" r="19" fill="#2E1065" stroke="#A78BFA" stroke-width="2"/>
    <text x="290" y="212" fill="#FFFFFF" font-size="18" font-weight="800" text-anchor="middle">⊕</text>
    <line class="flow-line" x1="309" y1="206" x2="346" y2="206" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <rect x="352" y="180" width="136" height="52" rx="10" fill="#064E3B" stroke="#34D399" stroke-width="2"/>
    <text x="420" y="211" fill="#FFFFFF" font-size="13" font-weight="800" text-anchor="middle">AES S-Kutusu</text>
    <line class="flow-line" x1="488" y1="206" x2="524" y2="206" stroke="#38BDF8" stroke-width="2.2" marker-end="url(#arrSky)"/>

    <rect x="530" y="180" width="144" height="52" rx="10" fill="#4C0519" stroke="#FB7185" stroke-width="2"/>
    <text x="602" y="211" fill="#FFFFFF" font-size="13" font-weight="800" text-anchor="middle">Hill (A · S)ᵀ</text>

    <!-- TUR GERİ DÖNÜŞ DÖNGÜSÜ -->
    <circle cx="712" cy="206" r="4" fill="#38BDF8"/>
    <polyline points="712,206 712,256 242,256 242,212" fill="none" stroke="#38BDF8" stroke-width="1.8" stroke-dasharray="5 3" marker-end="url(#arrSky)"/>
    <text x="477" y="272" fill="#7DD3FC" font-size="10" font-weight="800" text-anchor="middle">r &lt; {tur_sayisi} ise sonraki tur</text>

    <line class="flow-line" x1="674" y1="206" x2="774" y2="206" stroke="#34D399" stroke-width="2.4" marker-end="url(#arrEm)"/>

    <rect x="780" y="180" width="116" height="52" rx="10" fill="#064E3B" stroke="#34D399" stroke-width="2.2"/>
    <text x="838" y="202" fill="#FFFFFF" font-size="13.5" font-weight="800" text-anchor="middle" font-style="italic">Cᵢ</text>
    <text x="838" y="219" fill="#A7F3D0" font-size="10" font-weight="700" text-anchor="middle">Şifreli Blok</text>

    <!-- CBC GERİ BESLEME HATTI -->
    <circle cx="746" cy="206" r="4" fill="#34D399"/>
    <polyline points="746,206 746,318 542,318" fill="none" stroke="#34D399" stroke-width="2" marker-end="url(#arrEm)"/>
    <rect x="400" y="294" width="136" height="46" rx="10" fill="#172554" stroke="#34D399" stroke-width="1.8"/>
    <text x="468" y="322" fill="#D1FAE5" font-size="13" font-weight="800" text-anchor="middle">CBC</text>
    <polyline points="400,318 190,318 190,231" fill="none" stroke="#34D399" stroke-width="2" marker-end="url(#arrEm)"/>
    </svg>

    <div class="arch-legend">
    <div class="arch-leg-item"><b style="color:#FEF08A;">LFSR Anahtarı → LFSR:</b> 128-bit başlangıç anahtarı</div>
    <div class="arch-leg-item"><b style="color:#DDD6FE;">LFSR (B₁ ⊕ B₁₆):</b> Her tur için üretilen tur anahtarı</div>
    <div class="arch-leg-item"><b style="color:#6EE7B7;">CBC:</b> IV / Cᵢ₋₁ ile blok zincirleme</div>
    <div class="arch-leg-item"><b style="color:#FDA4AF;">S ve (A·S)ᵀ:</b> AES S-Kutusu ve sabit A matrisi (mod 256)</div>
    </div>
    </div>
    """
    render_html(svg)


def render_lfsr_animated_diagram(
    onc_hex: str,
    son_hex: str,
    ham_b: int,
    sag_b: int,
    k_ad: str,
    r_pos: int,
    c_pos: int,
) -> None:
    """
    Klasik LFSR geri besleme şeması formatında sabit başlıklı (kayma yapmayan)
    animasyonlu 128-bit (B1..B16) kaydırma yazmacı bileşeni.
    """
    durum = int(onc_hex, 16)
    mask128 = (1 << 128) - 1
    adimlar: List[Dict[str, Any]] = [{
        "step": 0,
        "hex": f"{durum:032X}",
        "x1": (durum >> 127) & 1,
        "x3": (durum >> 125) & 1,
        "x28": (durum >> 100) & 1,
        "x30": (durum >> 98) & 1,
        "fb": ((durum >> 127) ^ (durum >> 125) ^ (durum >> 100) ^ (durum >> 98)) & 1,
        "out_bits": "",
        "in_bits": "",
    }]
    out_bits = ""
    in_bits = ""
    for step in range(1, 9):
        x1 = (durum >> 127) & 1
        x3 = (durum >> 125) & 1
        x28 = (durum >> 100) & 1
        x30 = (durum >> 98) & 1
        fb = x1 ^ x3 ^ x28 ^ x30
        durum = ((durum << 1) & mask128) | fb
        out_bits += str(x1)
        in_bits += str(fb)
        adimlar.append({
            "step": step,
            "hex": f"{durum:032X}",
            "x1": x1,
            "x3": x3,
            "x28": x28,
            "x30": x30,
            "fb": fb,
            "out_bits": out_bits,
            "in_bits": in_bits,
        })

    payload = {
        "oncHex": onc_hex,
        "sonHex": son_hex,
        "hamHex": f"{ham_b:02X}",
        "sagHex": f"{sag_b:02X}",
        "targetLbl": f"{k_ad}({r_pos},{c_pos})",
        "palette": SHIFT_PALETTE,
        "steps": adimlar,
    }
    payload_json = json.dumps(payload)

    template = """<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8"/>
<style>
@import url('https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@600;700;800&family=JetBrains+Mono:wght@600;700;800&display=swap');
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    background: transparent;
    font-family: 'Plus Jakarta Sans', sans-serif;
    color: #F8FAFC;
    overflow: hidden;
}
.lfsr-wrap {
    background: linear-gradient(165deg, rgba(11, 19, 37, 0.98) 0%, rgba(7, 12, 24, 0.98) 100%);
    border: 1px solid rgba(56, 189, 248, 0.34);
    border-radius: 16px;
    padding: 13px 16px 13px 16px;
}
.top-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    margin-bottom: 10px;
}
.title-grp {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: nowrap;
    min-width: 0;
}
.title-txt {
    font-size: 0.88rem;
    font-weight: 800;
    color: #E0F2FE;
    letter-spacing: 0.02em;
    white-space: nowrap;
}
/* Sabit genişlikli rozet: metin değişse bile üst çubuk ve butonlar asla kaymaz */
.badge {
    display: inline-block;
    width: 205px;
    text-align: center;
    white-space: nowrap;
    flex-shrink: 0;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.72rem;
    font-weight: 800;
    padding: 4px 8px;
    border-radius: 999px;
    background: rgba(251, 191, 36, 0.16);
    border: 1px solid rgba(251, 191, 36, 0.5);
    color: #FEF08A;
}
.ctrl-grp {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: nowrap;
    flex-shrink: 0;
}
.btn {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.73rem;
    font-weight: 800;
    padding: 6px 10px;
    border-radius: 9px;
    border: 1px solid rgba(148, 163, 184, 0.35);
    background: #13203A;
    color: #E2E8F0;
    cursor: pointer;
    white-space: nowrap;
    transition: all 0.16s ease;
}
.btn:hover {
    border-color: #38BDF8;
    color: #FFFFFF;
    background: #1B2F55;
}
.btn.active {
    background: linear-gradient(135deg, #0891B2, #2563EB);
    border-color: #67E8F9;
    color: #FFFFFF;
}
.svg-box {
    width: 100%;
    overflow-x: auto;
}
svg {
    width: 100%;
    min-width: 720px;
    height: auto;
    display: block;
}
.wire-flow {
    stroke-dasharray: 8 6;
    animation: dashRun 0.9s linear infinite;
}
@keyframes dashRun {
    to { stroke-dashoffset: -28; }
}
.tile {
    transition: transform 0.85s cubic-bezier(0.4, 0, 0.2, 1), opacity 0.45s ease;
}
.tile.no-anim {
    transition: none !important;
}
.status-bar {
    margin-top: 8px;
    min-height: 36px;
    background: rgba(15, 23, 42, 0.9);
    border: 1px solid rgba(56, 189, 248, 0.26);
    border-radius: 10px;
    padding: 8px 12px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.78rem;
    color: #E2E8F0;
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
}
.hl-green { color: #6EE7B7; font-weight: 800; }
.hl-purple { color: #E9D5FF; font-weight: 800; }
.hl-amber { color: #FEF08A; font-weight: 800; }
.hl-cyan { color: #67E8F9; font-weight: 800; }
</style>
</head>
<body>
<div class="lfsr-wrap">
  <div class="top-bar">
    <div class="title-grp">
      <span class="title-txt">⚙️ 128-Bit LFSR Yazmacı</span>
      <span class="badge" id="phaseBadge">1) ÖNCESİ · 0/8 DARBE</span>
    </div>
    <div class="ctrl-grp">
      <button class="btn active" id="btnByteMode">⚡ Byte Kaydır</button>
      <button class="btn" id="btnBitStep">⏱️ Bit Darbe (+1)</button>
      <button class="btn" id="btnPlayPause">⏸ Durdur</button>
      <button class="btn" id="btnReset">↺ Sıfırla</button>
    </div>
  </div>

  <div class="svg-box">
    <svg viewBox="0 0 960 220" xmlns="http://www.w3.org/2000/svg">
      <defs>
        <marker id="arrAmber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#FBBF24"/>
        </marker>
        <marker id="arrGreen" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#34D399"/>
        </marker>
        <filter id="glowPulse" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="3.5" result="blur"/>
          <feMerge>
            <feMergeNode in="blur"/>
            <feMergeNode in="SourceGraphic"/>
          </feMerge>
        </filter>
      </defs>

      <!-- ÜST GERİ BESLEME HATTI -->
      <polyline points="106,104 106,38 242,38" fill="none" stroke="#FBBF24" stroke-width="2.4" class="wire-flow"/>
      <line x1="259" y1="104" x2="259" y2="54" stroke="#FBBF24" stroke-width="2.4" class="wire-flow"/>
      <polyline id="fbPath" points="275,38 934,38 934,132 899,132" fill="none" stroke="#FBBF24" stroke-width="2.6" class="wire-flow" marker-end="url(#arrAmber)"/>

      <rect x="78" y="64" width="56" height="19" rx="5" fill="#1E1B4B" stroke="#FBBF24" stroke-width="1"/>
      <text x="106" y="77" fill="#FEF08A" font-size="10.5" font-weight="800" text-anchor="middle" font-family="JetBrains Mono, monospace">x₁, x₃</text>

      <rect x="225" y="64" width="68" height="19" rx="5" fill="#1E1B4B" stroke="#FBBF24" stroke-width="1"/>
      <text x="259" y="77" fill="#FEF08A" font-size="10.5" font-weight="800" text-anchor="middle" font-family="JetBrains Mono, monospace">x₂₈, x₃₀</text>

      <circle id="xorCircle" cx="259" cy="38" r="16" fill="#1E1B4B" stroke="#FBBF24" stroke-width="2.4"/>
      <text x="259" y="45" fill="#FEF08A" font-size="21" font-weight="800" text-anchor="middle">⊕</text>

      <rect x="448" y="13" width="292" height="21" rx="6" fill="#0F172A" stroke="rgba(251,191,36,0.45)" stroke-width="1"/>
      <text x="594" y="27" fill="#FEF08A" font-size="10.5" font-weight="800" text-anchor="middle" font-family="JetBrains Mono, monospace">Geri Besleme: f = x₁ ⊕ x₃ ⊕ x₂₈ ⊕ x₃₀</text>

      <circle id="fbDot" cx="275" cy="38" r="6" fill="#E879F9" filter="url(#glowPulse)" opacity="0"/>

      <!-- SOL ÇIKIŞ OKU VE ÇIKAN B1 KUTUSU -->
      <line x1="80" y1="132" x2="62" y2="132" stroke="#34D399" stroke-width="2.4" marker-end="url(#arrGreen)"/>
      <rect id="exitSlot" x="8" y="106" width="48" height="52" rx="8" fill="rgba(16,185,129,0.14)" stroke="#10B981" stroke-width="1.8" stroke-dasharray="4 3"/>
      <text x="32" y="122" fill="#6EE7B7" font-size="8.5" font-weight="800" text-anchor="middle" font-family="JetBrains Mono, monospace">ÇIKAN</text>
      <text id="exitVal" x="32" y="143" fill="#FFFFFF" font-size="14" font-weight="800" text-anchor="middle" font-family="JetBrains Mono, monospace">--</text>

      <!-- 16'LI KAYDIRMA YAZMACI -->
      <rect x="81" y="102" width="816" height="60" rx="10" fill="#060B16" stroke="rgba(148,163,184,0.35)" stroke-width="1.4"/>
      <g id="slotBgLayer"></g>
      <g id="tileLayer"></g>
      <g id="slotLabelLayer"></g>

      <text x="489" y="205" fill="#93C5FD" font-size="11" font-weight="800" text-anchor="middle" font-family="JetBrains Mono, monospace">◀── 8 saat darbesinde tüm renkli byte'lar 1 kutu sola kayar · B₁ dışarı çıkar · yeni B₁₆ sağdan girer ──◀</text>
    </svg>
  </div>

  <div class="status-bar" id="statusBar"></div>
</div>

<script>
const DATA = __PAYLOAD__;
const SLOT_X0 = 83;
const SLOT_STEP = 51;
const TILE_W = 47;
const TILE_H = 52;
const TILE_Y = 106;

const slotBgLayer = document.getElementById('slotBgLayer');
const tileLayer = document.getElementById('tileLayer');
const slotLabelLayer = document.getElementById('slotLabelLayer');
const exitValEl = document.getElementById('exitVal');
const statusBar = document.getElementById('statusBar');
const phaseBadge = document.getElementById('phaseBadge');
const fbDot = document.getElementById('fbDot');
const btnByteMode = document.getElementById('btnByteMode');
const btnBitStep = document.getElementById('btnBitStep');
const btnPlayPause = document.getElementById('btnPlayPause');
const btnReset = document.getElementById('btnReset');

const SVG_NS = 'http://www.w3.org/2000/svg';
function svgEl(tag, attrs) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  return el;
}

for (let i = 0; i < 16; i++) {
  const x = SLOT_X0 + i * SLOT_STEP;
  slotBgLayer.appendChild(svgEl('rect', {
    x: x, y: TILE_Y, width: TILE_W, height: TILE_H, rx: 7,
    fill: 'rgba(15,23,42,0.7)', stroke: 'rgba(148,163,184,0.18)', 'stroke-width': 1
  }));
  const lbl = svgEl('text', {
    x: x + TILE_W / 2, y: 181,
    fill: i === 0 ? '#6EE7B7' : (i === 15 ? '#E9D5FF' : '#94A3B8'),
    'font-size': 10.5, 'font-weight': 800, 'text-anchor': 'middle',
    'font-family': 'JetBrains Mono, monospace'
  });
  lbl.textContent = 'B' + (i + 1);
  slotLabelLayer.appendChild(lbl);
}

let dotAnimId = null;
function pulseFeedbackDot(durationMs) {
  if (dotAnimId) cancelAnimationFrame(dotAnimId);
  const segs = [
    { x1: 275, y1: 38, x2: 934, y2: 38, len: 659 },
    { x1: 934, y1: 38, x2: 934, y2: 132, len: 94 },
    { x1: 934, y1: 132, x2: 899, y2: 132, len: 35 }
  ];
  const total = 659 + 94 + 35;
  const t0 = performance.now();
  fbDot.setAttribute('opacity', '1');
  function frame(now) {
    const p = Math.min(1, (now - t0) / durationMs);
    let dist = p * total;
    let cx = 275, cy = 38;
    for (const s of segs) {
      if (dist <= s.len) {
        const r = dist / s.len;
        cx = s.x1 + (s.x2 - s.x1) * r;
        cy = s.y1 + (s.y2 - s.y1) * r;
        break;
      }
      dist -= s.len;
    }
    fbDot.setAttribute('cx', cx.toFixed(1));
    fbDot.setAttribute('cy', cy.toFixed(1));
    if (p < 1) {
      dotAnimId = requestAnimationFrame(frame);
    } else {
      fbDot.setAttribute('opacity', '0');
    }
  }
  dotAnimId = requestAnimationFrame(frame);
}

let byteTiles = [];
let newB16Tile = null;
let mode = 'byte';
let playing = true;
let byteShifted = false;
let bitStep = 0;
let loopTimer = null;

function buildByteTiles() {
  tileLayer.innerHTML = '';
  byteTiles = [];
  for (let i = 0; i < 16; i++) {
    const hx = DATA.oncHex.slice(2 * i, 2 * i + 2);
    const x = SLOT_X0 + i * SLOT_STEP;
    let stroke, fill, txtC, tag;
    if (i === 0) {
      stroke = '#10B981'; fill = 'rgba(16,185,129,0.28)'; txtC = '#FFFFFF'; tag = 'ÇIKAR';
    } else {
      const pal = DATA.palette[i - 1];
      stroke = pal[0]; fill = pal[1]; txtC = pal[2]; tag = 'B' + (i + 1);
    }
    const g = svgEl('g', { class: 'tile no-anim' });
    g.appendChild(svgEl('rect', {
      x: x, y: TILE_Y, width: TILE_W, height: TILE_H, rx: 7,
      fill: fill, stroke: stroke, 'stroke-width': i === 0 ? 2 : 1.6
    }));
    const t1 = svgEl('text', {
      x: x + TILE_W / 2, y: TILE_Y + 15, fill: '#CBD5E1',
      'font-size': 8.2, 'font-weight': 700, 'text-anchor': 'middle',
      'font-family': 'JetBrains Mono, monospace'
    });
    t1.textContent = tag;
    const t2 = svgEl('text', {
      x: x + TILE_W / 2, y: TILE_Y + 37, fill: txtC,
      'font-size': 14.5, 'font-weight': 800, 'text-anchor': 'middle',
      'font-family': 'JetBrains Mono, monospace'
    });
    t2.textContent = hx;
    g.appendChild(t1);
    g.appendChild(t2);
    tileLayer.appendChild(g);
    byteTiles.push(g);
  }

  const xNew = SLOT_X0 + 15 * SLOT_STEP;
  const gn = svgEl('g', { class: 'tile no-anim' });
  gn.style.transform = 'translateX(44px)';
  gn.style.opacity = '0';
  gn.appendChild(svgEl('rect', {
    x: xNew, y: TILE_Y, width: TILE_W, height: TILE_H, rx: 7,
    fill: 'rgba(168,85,247,0.34)', stroke: '#C084FC', 'stroke-width': 2
  }));
  const nt1 = svgEl('text', {
    x: xNew + TILE_W / 2, y: TILE_Y + 15, fill: '#E9D5FF',
    'font-size': 8.2, 'font-weight': 800, 'text-anchor': 'middle',
    'font-family': 'JetBrains Mono, monospace'
  });
  nt1.textContent = 'YENİ';
  const nt2 = svgEl('text', {
    x: xNew + TILE_W / 2, y: TILE_Y + 37, fill: '#FFFFFF',
    'font-size': 14.5, 'font-weight': 800, 'text-anchor': 'middle',
    'font-family': 'JetBrains Mono, monospace'
  });
  nt2.textContent = DATA.sagHex;
  gn.appendChild(nt1);
  gn.appendChild(nt2);
  tileLayer.appendChild(gn);
  newB16Tile = gn;
}

function setByteState(shifted, animate) {
  byteShifted = shifted;
  byteTiles.forEach((g, idx) => {
    g.classList.toggle('no-anim', !animate);
    if (!shifted) {
      g.style.transform = 'translateX(0px)';
      g.style.opacity = '1';
    } else if (idx === 0) {
      g.style.transform = 'translateX(-75px)';
      g.style.opacity = '0';
    } else {
      g.style.transform = 'translateX(-' + SLOT_STEP + 'px)';
      g.style.opacity = '1';
    }
  });
  if (newB16Tile) {
    newB16Tile.classList.toggle('no-anim', !animate);
    newB16Tile.style.transform = shifted ? 'translateX(0px)' : 'translateX(44px)';
    newB16Tile.style.opacity = shifted ? '1' : '0';
  }
  exitValEl.textContent = shifted ? DATA.hamHex : '--';

  if (!shifted) {
    phaseBadge.textContent = '1) ÖNCESİ · 0/8 DARBE';
    statusBar.innerHTML =
      '<span>Durum: <span class="hl-amber">Başlangıç (0/8)</span> · Çıkışa hazır <span class="hl-green">B₁ = 0x' + DATA.hamHex + '</span></span>' +
      '<span>Hedef: <span class="hl-cyan">' + DATA.targetLbl + '</span></span>';
  } else {
    phaseBadge.textContent = '2) SONRASI · 8/8 DARBE';
    statusBar.innerHTML =
      '<span>Çıkan <span class="hl-green">B₁ = 0x' + DATA.hamHex + '</span> · Sola kaydı · Giren <span class="hl-purple">B₁₆ = 0x' + DATA.sagHex + '</span></span>' +
      '<span>Hedef: <span class="hl-cyan">' + DATA.targetLbl + '</span></span>';
  }
}

function renderBitStep(stepIdx) {
  bitStep = stepIdx;
  const st = DATA.steps[stepIdx];
  tileLayer.innerHTML = '';
  for (let i = 0; i < 16; i++) {
    const hx = st.hex.slice(2 * i, 2 * i + 2);
    const x = SLOT_X0 + i * SLOT_STEP;
    const isTap = (i === 0 || i === 3);
    const isEnd = (i === 15);
    const stroke = i === 0 ? '#34D399' : (isEnd ? '#C084FC' : (isTap ? '#FBBF24' : '#38BDF8'));
    const fill = i === 0 ? 'rgba(16,185,129,0.22)' : (isEnd ? 'rgba(168,85,247,0.22)' : (isTap ? 'rgba(251,191,36,0.16)' : 'rgba(15,23,42,0.92)'));
    const g = svgEl('g', {});
    g.appendChild(svgEl('rect', {
      x: x, y: TILE_Y, width: TILE_W, height: TILE_H, rx: 7,
      fill: fill, stroke: stroke, 'stroke-width': (i === 0 || isTap || isEnd) ? 1.8 : 1.2
    }));
    const t2 = svgEl('text', {
      x: x + TILE_W / 2, y: TILE_Y + 32, fill: '#FFFFFF',
      'font-size': 14.5, 'font-weight': 800, 'text-anchor': 'middle',
      'font-family': 'JetBrains Mono, monospace'
    });
    t2.textContent = hx;
    g.appendChild(t2);
    tileLayer.appendChild(g);
  }
  exitValEl.textContent = stepIdx === 8 ? DATA.hamHex : (st.out_bits.length ? st.out_bits.slice(-4) : '--');
  phaseBadge.textContent = 'SAAT DARBESİ · ' + stepIdx + ' / 8';

  if (stepIdx === 0) {
    statusBar.innerHTML =
      '<span>Başlangıç yüklü. <span class="hl-amber">Bit Darbe (+1)</span> ile her saat darbesini tek tek ilerlet.</span>' +
      '<span>Sıradaki f = <span class="hl-purple">' + st.x1 + '⊕' + st.x3 + '⊕' + st.x28 + '⊕' + st.x30 + ' = ' + st.fb + '</span></span>';
  } else {
    pulseFeedbackDot(480);
    statusBar.innerHTML =
      '<span>Darbe <span class="hl-amber">' + stepIdx + '/8</span>: x₁=' + st.x1 + ' ⊕ x₃=' + st.x3 + ' ⊕ x₂₈=' + st.x28 + ' ⊕ x₃₀=' + st.x30 + ' → <span class="hl-purple">f=' + st.fb + '</span></span>' +
      '<span>Çıkan B₁: <span class="hl-green">' + st.out_bits.padEnd(8, '·') + '</span> | Yeni B₁₆: <span class="hl-purple">' + st.in_bits.padEnd(8, '·') + '</span></span>';
  }
}

function clearTimers() {
  if (loopTimer) { clearTimeout(loopTimer); loopTimer = null; }
}

function runByteLoop() {
  clearTimers();
  if (!playing || mode !== 'byte') return;
  if (!byteShifted) {
    loopTimer = setTimeout(() => {
      if (!playing || mode !== 'byte') return;
      pulseFeedbackDot(650);
      setByteState(true, true);
      runByteLoop();
    }, 1450);
  } else {
    loopTimer = setTimeout(() => {
      if (!playing || mode !== 'byte') return;
      setByteState(false, false);
      requestAnimationFrame(() => runByteLoop());
    }, 2400);
  }
}

function updateButtons() {
  btnByteMode.classList.toggle('active', mode === 'byte');
  btnBitStep.classList.toggle('active', mode === 'bit');
  btnPlayPause.textContent = playing ? '⏸ Durdur' : '▶ Oynat';
}

btnByteMode.addEventListener('click', () => {
  clearTimers();
  mode = 'byte';
  playing = true;
  buildByteTiles();
  setByteState(false, false);
  updateButtons();
  setTimeout(() => {
    pulseFeedbackDot(650);
    setByteState(true, true);
    runByteLoop();
  }, 120);
});

btnBitStep.addEventListener('click', () => {
  clearTimers();
  mode = 'bit';
  playing = false;
  updateButtons();
  const nextStep = (bitStep >= 8) ? 1 : (bitStep + 1);
  renderBitStep(nextStep);
});

btnPlayPause.addEventListener('click', () => {
  if (mode === 'bit') {
    mode = 'byte';
    playing = true;
    buildByteTiles();
    setByteState(false, false);
    updateButtons();
    runByteLoop();
    return;
  }
  playing = !playing;
  updateButtons();
  if (playing) {
    runByteLoop();
  } else {
    clearTimers();
  }
});

btnReset.addEventListener('click', () => {
  clearTimers();
  if (mode === 'byte') {
    buildByteTiles();
    setByteState(false, false);
    if (playing) runByteLoop();
  } else {
    renderBitStep(0);
  }
});

buildByteTiles();
setByteState(false, false);
updateButtons();
runByteLoop();
</script>
</body>
</html>
"""
    components.html(template.replace("__PAYLOAD__", payload_json), height=390, scrolling=False)


def render_lfsr_native_section(sifreleyici: KMH128, bicim: str) -> None:
    """Doğrudan başlangıç tohumu, animasyonlu LFSR şeması ve tıklanabilir K_r matrisi."""
    toplam_anahtar = len(sifreleyici.tur_anahtarlari)
    if int(st.session_state["lfsr_key_idx"]) >= toplam_anahtar:
        st.session_state["lfsr_key_idx"] = 0
    if int(st.session_state["lfsr_byte_idx"]) >= 16:
        st.session_state["lfsr_byte_idx"] = 0

    k_idx = int(st.session_state["lfsr_key_idx"])
    b_idx = int(st.session_state["lfsr_byte_idx"])
    r_pos, c_pos = divmod(b_idx, 4)
    k_ad = f"K{k_idx + 1}"

    giris_hex = sifreleyici.lfsr.baslangic_hex
    ilerleyen_byte = k_idx * 16 + b_idx
    ilerleyen_darbe = ilerleyen_byte * 8

    if ilerleyen_byte == 0:
        konum_notu = "📍 Şu an tam başlangıçtasın: K1(0,0) hücresi, doğrudan girdiğin 128-bit anahtar (B₁..B₁₆) ile ısınmasız olarak üretilir."
    else:
        konum_notu = (
            f"📍 Şu an incelenen {k_ad}({r_pos},{c_pos}) hücresi için yazmaç, başlangıç anahtarının üzerine "
            f"{ilerleyen_byte} byte ({ilerleyen_darbe} saat darbesi) kaydırılmış durumdadır."
        )

    render_html(f"""
    <div class="seed-flow-card">
    <div class="seed-flow-hdr">🔑 128-Bit LFSR Başlangıç Durumu (Doğrudan Tohum, Isınmasız)</div>
    <div class="seed-box" style="--sc:#38BDF8;">
    <div class="seed-lbl">LFSR Anahtarı (B₁..B₁₆)</div>
    <div class="seed-hex">{hex_grupla(giris_hex)}</div>
    <div class="seed-desc">Sol menüden girdiğin 128-bit anahtar herhangi bir özet veya ısınma turu olmadan doğrudan LFSR yazmacına yüklenir</div>
    </div>
    <div class="seed-offset-note">{konum_notu}</div>
    </div>
    """)

    key_opts = [
        (f"K{i + 1}", i)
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

    rec = sifreleyici.anahtar_uretim_izi[k_idx][b_idx]
    onc_hex = str(rec["onceki_durum"])
    son_hex = str(rec["sonraki_durum"])
    ham_b = int(rec["ham_byte"])
    sag_b = int(rec["sag_byte"])
    k_val = int(rec["anahtar_byte"])

    # Animasyonlu Klasik LFSR Diyagramı
    render_lfsr_animated_diagram(onc_hex, son_hex, ham_b, sag_b, k_ad, r_pos, c_pos)

    # Çıkan B1 ve Giren B16 XOR 3'lü Kart Şeridi
    render_html(f"""
    <div class="filter-cards">
    <div class="fstep" style="--fc:#34D399;">
    <div class="fstep-lbl">Dışarı Çıkan Byte (B₁)</div>
    <div class="fstep-main">B₁ = 0x{ham_b:02X}</div>
    <div class="fstep-sub">Ondalık: {ham_b} · {ham_b:08b}</div>
    </div>
    <div class="fstep" style="--fc:#C084FC;">
    <div class="fstep-lbl">Yeni En Sağ Byte (B₁₆)</div>
    <div class="fstep-main">B₁₆ = 0x{sag_b:02X}</div>
    <div class="fstep-sub">Ondalık: {sag_b} · {sag_b:08b}</div>
    </div>
    <div class="fstep" style="--fc:#22D3EE;">
    <div class="fstep-lbl">XOR Sonucu → {k_ad}({r_pos},{c_pos})</div>
    <div class="fstep-main">0x{ham_b:02X} ⊕ 0x{sag_b:02X} = 0x{k_val:02X}</div>
    <div class="fstep-sub">Ondalık: {k_val}</div>
    </div>
    </div>
    """)

    col_xor, col_mat = st.columns([1.65, 1], gap="medium")
    with col_xor:
        render_vertical_xor_card(
            baslik=f"{k_ad}({r_pos},{c_pos}) Hücresinin Alt Alta 8-Bit XOR Hesabı (B₁ ⊕ B₁₆)",
            lbl1=f"Çıkan B₁ (0x{ham_b:02X})",
            val1=ham_b,
            lbl2=f"Giren B₁₆ (0x{sag_b:02X})",
            val2=sag_b,
            lbl_res=f"{k_ad}({r_pos},{c_pos})",
            val_res=k_val,
            renk="#FBBF24",
            alt_not=f"Sağdaki <b>{k_ad}</b> matrisinde herhangi bir hücreye tıklayarak o hücrenin LFSR animasyonunu anında izleyebilirsin.",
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
                f"<td style='color:#6EE7B7;font-weight:800;'>0x{b['ham_byte']:02X} ({b['ham_byte']})</td>"
                f"<td style='color:#DDD6FE;font-weight:800;'>0x{b['sag_byte']:02X} ({b['sag_byte']})</td>"
                f"<td style='color:#67E8F9;font-weight:800;'>0x{b['anahtar_byte']:02X} ({b['anahtar_byte']})</td>"
                f"</tr>"
            )
        render_html(f"""
        <div class="pro-table-wrap">
        <table class="pro-table">
        <thead>
        <tr>
        <th>Hücre</th><th>Dışarı Çıkan 8 Bit</th><th>B₁ (Çıktı)</th><th>B₁₆ (Yeni)</th><th>Anahtar k = B₁ ⊕ B₁₆</th>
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
    """Sabit butonlu tur seçicisi ve doğrudan tıklanabilir 4×4 matrislerle Şifreleme / Çözme ekranı."""
    blok_no = int(b_iz["blok_no"])
    tur_sayisi = sifreleyici.tur_sayisi
    toplam_asama = tur_sayisi + 1
    s_key = f"{yon}_stage_idx"
    sub_key = f"{yon}_sub_idx"

    if int(st.session_state[s_key]) >= toplam_asama:
        st.session_state[s_key] = 0
        st.session_state[sub_key] = 0

    onc_cbc_ad = "IV (Başlangıç Vektörü)" if blok_no == 1 else f"Önceki Şifreli Blok C{blok_no - 1}"

    if yon == "enc":
        stage_labels = ["CBC"] + [f"Tur {t}" for t in range(1, tur_sayisi + 1)]
    else:
        stage_labels = [f"Ters {t}" for t in range(tur_sayisi, 0, -1)] + ["CBC Tersi"]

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

    tur_icinde = (yon == "enc" and 1 <= s_idx <= tur_sayisi) or (yon == "dec" and 0 <= s_idx < tur_sayisi)
    if tur_icinde:
        if yon == "enc":
            sub_adlar = [
                f"1️⃣  LFSR Anahtarı (⊕ K{s_idx})",
                "2️⃣  AES S-Kutusu",
                "3️⃣  Hill (mod 256) + Transpoz",
            ]
        else:
            gercek_tur = tur_sayisi - s_idx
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
                width="stretch",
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
                    f"128-Bit LFSR Tur Anahtarı K{tn} ile XOR",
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
                    "4×4 Hill Çarpımı (mod 256) ve Transpoz: (A · S)ᵀ",
                    "Sabit A matrisiyle mod 256 çarpım + transpoz",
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
                        render_clickable_mat4_card("Sabit Matris A", f"Satır {hr} Vurgulu", sifreleyici.A, "rose", "#FB7185", bicim, f"enc_h1_{tn}", hi_row=hr, hi_style="rose")
                    with op1:
                        render_html('<div class="eq-op-mid">·</div>')
                    with c2:
                        render_clickable_mat4_card("S-Kutusu Çıktısı S", f"Sütun {hc} Vurgulu", S_in, "emerald", "#34D399", bicim, f"enc_h2_{tn}", hi_col=hc, hi_style="emerald")
                    with op2:
                        render_html('<div class="eq-op-mid">=</div>')
                    with c3:
                        render_clickable_mat4_card("Çarpım (A · S)", f"Seçili Hücre ({hr},{hc})", H_ham, "amber", "#FBBF24", bicim, f"enc_h3_{tn}", hi_cell=(hr, hc))

                terimler: List[str] = []
                carpimlar: List[int] = []
                for k in range(4):
                    a_k = sifreleyici.A[hr][k]
                    s_k = S_in[k][hc]
                    p_k = a_k * s_k
                    carpimlar.append(p_k)
                    terimler.append(
                        f'<div class="gf-term-row">'
                        f'Terim {k + 1}: A[{hr},{k}] × S[{k},{hc}] = '
                        f'<span style="color:#FDA4AF;font-weight:800;">{a_k}</span> × '
                        f'<span style="color:#6EE7B7;font-weight:800;">{s_k} (0x{s_k:02X})</span> = '
                        f'<span style="color:#FDE68A;font-weight:800;">{p_k}</span>'
                        f'</div>'
                    )
                ham_toplam = sum(carpimlar)
                son_val = H_ham[hr][hc]
                tr_not = (
                    f"({hr},{hc}) köşegen hücresi olduğu için transpozda yeri değişmez."
                    if hr == hc
                    else f"Transpoz satır ile sütunu yer değiştirdiği için ({hr},{hc}) hücresi aşağıda <b>({hc},{hr})</b> konumuna geçer."
                )
                render_html(f"""
                <div class="zoom-box" style="--zc:#FB7185;">
                <div class="zoom-title">🔎 (A · S) Matrisinin ({hr},{hc}) Hücresi mod 256 Açık Hesabı</div>
                <div class="zoom-rule"><b>Kural:</b> A'nın <b>{hr + 1}. satırı</b> ile S'nin <b>{hc + 1}. sütunu</b> standart olarak çarpılıp toplanır ve <b>mod 256</b> alınır.</div>
                <div class="gf-term-list">{"".join(terimler)}</div>
                <div class="formula-callout" style="margin:0;">
                • <b>Toplam (mod 256):</b> <span class="mono">({carpimlar[0]} + {carpimlar[1]} + {carpimlar[2]} + {carpimlar[3]}) mod 256 = {ham_toplam} mod 256 = {son_val} (0x{son_val:02X})</span><br/>
                • <b>Transpoz Adımı:</b> {tr_not}
                </div>
                </div>
                """)

                with st.container():
                    render_html('<div class="eq-strip-marker"></div>')
                    _, c1, op1, c2, _ = st.columns([0.35, 1, 0.22, 1, 0.35])
                    with c1:
                        render_clickable_mat4_card("Çarpım (A · S)", f"Konum ({hr},{hc})", H_ham, "amber", "#FBBF24", bicim, f"enc_ht1_{tn}", hi_cell=(hr, hc))
                    with op1:
                        render_html('<div class="eq-op-mid">ᵀ➜</div>')
                    with c2:
                        render_clickable_mat4_card(
                            f"Tur {tn} Çıktısı (A·S)ᵀ",
                            f"Transpoz → ({hc},{hr})",
                            H_out,
                            "cyan",
                            "#22D3EE",
                            bicim,
                            f"enc_ht2_{tn}",
                            hi_cell=(hc, hr),
                            transpose_click=True,
                        )
                if tn == tur_sayisi:
                    st.success(f"✓ Blok {blok_no} şifrelemesi tamamlandı → Şifreli Hex: **{b_iz['sifreli_blok'].hex().upper()}**")

    else:
        c_iz = b_iz["cozme_izi"]

        if 0 <= s_idx < tur_sayisi:
            tv = c_iz["turlar"][s_idx]
            tn = int(tv["tur"])

            if sub_idx == 0:
                render_step_header(
                    f"TERS TUR {tn} · ADIM 1 / 3",
                    "Transpoz Geri Alma ve Ters Hill (mod 256): A⁻¹ · (Sᵀ)",
                    "Hill katmanı A⁻¹ (mod 256) ile geri çözülür",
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
                        render_html('<div class="eq-op-mid">·</div>')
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
                    p_k = a_k * s_k
                    carpimlar.append(p_k)
                    terimler.append(
                        f'<div class="gf-term-row">'
                        f'Terim {k + 1}: A⁻¹[{hr},{k}] × Sᵀ[{k},{hc}] = '
                        f'<span style="color:#FDA4AF;font-weight:800;">{a_k} (0x{a_k:02X})</span> × '
                        f'<span style="color:#7DD3FC;font-weight:800;">{s_k} (0x{s_k:02X})</span> = '
                        f'<span style="color:#FDE68A;font-weight:800;">{p_k}</span>'
                        f'</div>'
                    )
                ham_toplam = sum(carpimlar)
                son_val = H_out[hr][hc]
                render_html(f"""
                <div class="zoom-box" style="--zc:#FB7185;">
                <div class="zoom-title">🔎 ({hr},{hc}) Hücresi İçin Ters Hill (A⁻¹ · Sᵀ mod 256) Hesabı</div>
                <div class="zoom-rule">Önce giriş matrisinin transpozu (Sᵀ) alınır, sonra A⁻¹'in <b>{hr + 1}. satırı</b> ile Sᵀ'nin <b>{hc + 1}. sütunu</b> çarpılıp toplanır ve <b>mod 256</b> alınır.</div>
                <div class="gf-term-list">{"".join(terimler)}</div>
                <div class="formula-callout" style="margin:0;">
                • <b>Toplam (mod 256):</b> <span class="mono">({carpimlar[0]} + {carpimlar[1]} + {carpimlar[2]} + {carpimlar[3]}) mod 256 = {ham_toplam} mod 256 = {son_val} (0x{son_val:02X})</span>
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
    <tr><th>Karakter</th><th>Unicode</th><th>Ondalık</th><th>Hex</th><th>İkilik (8-bit UTF-8)</th></tr>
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


# =============================================================================
# YAN MENÜ (KONTROL PANELİ — HILL, LFSR, TUR VE ADIM ADIM ANLATIM IV/GÖRÜNÜM)
# =============================================================================

with st.sidebar:
    render_html("""
    <div style="padding:6px 2px 14px 2px;border-bottom:1px solid rgba(56,189,248,0.22);margin-bottom:14px;">
    <div style="font-size:1.2rem;font-weight:800;color:#67E8F9;letter-spacing:0.02em;">🎛️ KONTROL PANELİ</div>
    <div style="font-size:0.84rem;color:#CBD5E1;margin-top:2px;">KMH-128 Anahtar & Mimari Ayarları</div>
    </div>
    """)

    st.markdown("#### 1. Sabit 4×4 Hill Matrisi $A$ (mod 256)")
    st.caption("Sabit matris kullanılır (değiştirilemez)")

    hill_A: Matris4x4 = [satir[:] for satir in VARSAYILAN_HILL_4X4]
    h_analiz = hill_matris_analiz_mod256(hill_A)

    with st.container():
        render_html('<div class="mat-bracket-marker"></div>')
        for _r in range(4):
            _cols = st.columns(4, gap="small")
            for _c in range(4):
                _cols[_c].text_input(
                    f"a_{_r}_{_c}",
                    value=str(hill_A[_r][_c]),
                    key=f"fixed_mat_{_r}_{_c}",
                    disabled=True,
                    label_visibility="collapsed",
                )

    render_html(f"""
    <div class="status-box status-ok">
    <span class="dot" style="background:#34D399;"></span>
    <span>Sabit Matris · Tersinir | det(A) ≡ {h_analiz['det_mod256']} (mod 256)</span>
    </div>
    """)

    st.divider()
    st.markdown("#### 2. 128-Bit LFSR Anahtarı")
    lfsr_hex = st.text_input("32 Hex karakter (128 bit)", max_chars=32, key="key_lfsr") or ""
    st.button("⚡ Rastgele 128-Bit Anahtar", width="stretch", on_click=rastgele_lfsr_yukle, key="btn_rand_lfsr")

    st.divider()
    tur_sayisi = int(st.slider("Tur Sayısı (R)", min_value=1, max_value=12, key="key_rounds"))

    if tur_sayisi < 10:
        render_html("""
        <div class="status-box status-warn">
        <span class="dot" style="background:#FBBF24;"></span>
        <span>R &lt; 10: Yalnızca eğitim ve inceleme amaçlı düşük tur sayısı.</span>
        </div>
        """)

    st.divider()
    st.markdown("#### 3. Adım Adım Anlatım Ayarları")

    bicim_sec = st.radio(
        "Matris Gösterimi",
        options=["Hex (00–FF)", "Ondalık (0–255)"],
        key="trace_fmt_radio",
        horizontal=True,
    ) or "Hex (00–FF)"
    bicim = "hex" if bicim_sec.startswith("Hex") else "dec"

    st.caption("Sabit CBC Başlangıç Vektörü (IV)")
    aktif_iv_hex = SABIT_ORNEK_IV_HEX
    aktif_iv_bytelar = bytes.fromhex(aktif_iv_hex)
    render_html(f'<div class="sb-iv-chip">IV: {aktif_iv_hex}</div>')

    render_html("""
    <div style="background:rgba(56,189,248,0.1);border:1px solid rgba(56,189,248,0.34);border-radius:12px;padding:11px 13px;font-size:0.82rem;color:#E2E8F0;line-height:1.55;margin-top:8px;">
    <b style="color:#67E8F9;">Kip: CBC (128-Bit Blok Zincirleme)</b><br/>
    Her 16-byte blok PKCS#7 ile tamamlanır ve sabit 16-byte IV kullanılarak CBC kipiyle zincirlenir.
    </div>
    """)

    render_html("""
    <div style="background:rgba(245,158,11,0.09);border:1px solid rgba(251,191,36,0.34);border-radius:12px;padding:11px 13px;font-size:0.8rem;color:#FEF3C7;line-height:1.52;margin-top:10px;">
    <b style="color:#FDE68A;">Akademik & Gizlilik Notu:</b><br/>
    • Eğitim ve deneysel tasarım prototipidir; LFSR anahtar çizelgesi bağımsız kriptoanalizden geçmemiştir.<br/>
    • Şifreleme sunucu tarafında çalışır; gerçek hassas verilerinizi girmeyiniz.
    </div>
    """)

# =============================================================================
# ÜST BANNER VE 3-KARTLI ÜST MENÜ
# =============================================================================

hill_tuple = tuple(tuple(satir) for satir in hill_A)
try:
    sifreleyici = motor_getir(hill_tuple, lfsr_hex.strip().upper(), tur_sayisi)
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
        width="stretch",
        on_click=sayfa_sec,
        args=(nav_id,),
        key=f"nav_btn_{nav_id}",
    )
render_html('<div class="nav-divider"></div>')

aktif_sayfa = st.session_state["aktif_sayfa"]

# =============================================================================
# SAYFA 1: METİN ŞİFRELEME VE ÇÖZME (CBC)
# =============================================================================

if aktif_sayfa == "metin":
    render_full_system_schematic(tur_sayisi)

    col_s, col_c = st.columns(2, gap="large")

    with col_s:
        render_step_header(
            "ŞİFRELEME",
            "Açık Metinden Şifreli Pakete",
            "CBC + PKCS#7",
            "#22D3EE",
            "rgba(34,211,238,0.14)",
        )
        metin_in = st.text_area(
            "Açık Metin (Türkçe / UTF-8, en fazla 5000 karakter)",
            value="Akdeniz Üniversitesi Matematik Bölümü — KMH-128 Projesi",
            height=125,
            max_chars=5000,
            key="enc_plain_in",
        ) or ""

        if st.button("🚀 Metni CBC ile Şifrele", type="primary", width="stretch", key="btn_enc"):
            if not metin_in:
                st.warning("Lütfen şifrelenecek bir metin gir.")
            else:
                ham = metin_in.encode("utf-8")
                _, ct = sifreleyici.sifrele_cbc(ham, iv=aktif_iv_bytelar)
                ct_hex = ct.hex().upper()
                cig_olcum = cig_etkisi_blok_testi(sifreleyici, deneme_sayisi=64)

                st.session_state["enc_ct_out"] = ct_hex
                st.session_state["enc_cig_ort"] = cig_olcum["ortalama_%"]
                st.session_state["enc_cig_p"] = cig_olcum["p_degeri"]

                st.session_state["dec_ct_in"] = ct_hex
                st.session_state["dec_lfsr_in"] = lfsr_hex.strip().upper()
                st.session_state["dec_status"] = ""
                st.session_state["dec_msg"] = ""

        st.text_input(
            "Başlangıç Vektörü — IV (Hex, 16 Byte · Sabit)",
            value=aktif_iv_hex,
            disabled=True,
            key="enc_iv_fixed_view",
        )

        if st.session_state["enc_ct_out"]:
            st.text_area("Şifreli Metin (Hex)", height=105, key="enc_ct_out")

            paket_icerik = (
                f"ALGORITMA: KMH-128 (CBC)\n"
                f"TUR: {tur_sayisi}\n"
                f"IV: {aktif_iv_hex}\n"
                f"CIPHERTEXT: {st.session_state['enc_ct_out']}\n"
            )
            st.download_button(
                "💾 Şifreli Paketi (.txt) İndir",
                data=paket_icerik.encode("utf-8"),
                file_name="kmh128_sifreli_paket.txt",
                mime="text/plain",
                width="stretch",
                key="dl_enc_pkg",
            )

            mc1, mc2 = st.columns(2)
            mc1.metric(
                "Ham Blok Çığ Etkisi (64 deneme)",
                f"%{st.session_state['enc_cig_ort']:.2f}",
                f"p = {st.session_state['enc_cig_p']:.4f}",
            )
            mc2.metric(
                "Şifreli Uzunluk",
                f"{len(st.session_state['enc_ct_out']) // 2} Byte",
                f"CBC · {tur_sayisi} Tur",
            )

    with col_c:
        render_step_header(
            "ŞİFRE ÇÖZME",
            "CBC Şifre Çözme & 1-Bit Testi",
            "Doğrudan CBC Çözme",
            "#34D399",
            "rgba(52,211,153,0.14)",
        )
        coz_lfsr = st.text_input("Çözme 128-Bit LFSR Anahtarı (32 Hex)", max_chars=32, key="dec_lfsr_in") or ""

        q1, q2 = st.columns(2, gap="small")
        q1.button("✅ Doğruları Yükle", width="stretch", on_click=dogru_degerleri_yukle, key="btn_ok_key")
        q2.button("⚠️ Anahtar 1-Bit", width="stretch", on_click=tek_bit_boz_anahtar, key="btn_bad_key")

        ct_hex_in = st.text_area("Şifreli Metin (Hex)", height=105, max_chars=24000, key="dec_ct_in") or ""
        st.text_input(
            "Başlangıç Vektörü — IV (Hex, 16 Byte · Sabit)",
            value=aktif_iv_hex,
            disabled=True,
            key="dec_iv_fixed_view",
        )

        if st.button("🔓 Şifreyi Çöz", type="primary", width="stretch", key="btn_dec"):
            if not ct_hex_in.strip():
                st.session_state["dec_status"] = "warn"
                st.session_state["dec_msg"] = "Önce sol taraftan bir metin şifrele (Şifreli metin gereklidir)."
            else:
                try:
                    cozucu = motor_getir(hill_tuple, coz_lfsr.strip().upper(), tur_sayisi)
                    ct_bytelar = bytes.fromhex(ct_hex_in.strip())
                    cozulmus = cozucu.coz_cbc(ct_bytelar, aktif_iv_bytelar).decode("utf-8")
                    st.session_state["dec_plain_out"] = cozulmus
                    st.session_state["dec_status"] = "ok"
                    st.session_state["dec_msg"] = "✓ Şifre başarıyla çözüldü!"
                except Exception:
                    st.session_state["dec_plain_out"] = ""
                    st.session_state["dec_status"] = "err"
                    st.session_state["dec_msg"] = (
                        "✗ Çözme başarısız: anahtar veya şifreli veri hatalı."
                    )

        if st.session_state["dec_status"] == "ok":
            st.success(st.session_state["dec_msg"])
            st.code(st.session_state["dec_plain_out"], language=None)
            st.download_button(
                "💾 Çözülen Metni (.txt) İndir",
                data=st.session_state["dec_plain_out"].encode("utf-8"),
                file_name="kmh128_cozulen_metin.txt",
                mime="text/plain",
                width="stretch",
                key="dl_dec_plain",
            )
        elif st.session_state["dec_status"] == "err":
            st.error(st.session_state["dec_msg"])
        elif st.session_state["dec_status"] == "warn":
            st.warning(st.session_state["dec_msg"])

# =============================================================================
# SAYFA 2: ADIM ADIM ANLATIM (FERAH SUNUM MODU — METİN SADECE 1. AŞAMADA)
# =============================================================================

elif aktif_sayfa == "adim":
    ASAMALAR = [
        (1, "1️⃣  Metin & 128b Blok"),
        (2, "2️⃣  Hill Matrisi & LFSR"),
        (3, "3️⃣  Şifreleme Adımları"),
        (4, "4️⃣  Şifre Çözme Adımları"),
    ]
    st_cols = st.columns(4, gap="small")
    aktif_asama = int(st.session_state["aktif_asama"])
    for col, (a_no, a_lbl) in zip(st_cols, ASAMALAR):
        col.button(
            a_lbl,
            type="primary" if aktif_asama == a_no else "secondary",
            width="stretch",
            on_click=asama_sec,
            args=(a_no,),
            key=f"stage_btn_{a_no}",
        )

    render_html(f"""
    <div class="progress-track">
    <div class="progress-fill" style="width:{aktif_asama * 25}%;"></div>
    </div>
    """)

    # Açık metin giriş kutusu YALNIZCA 1. aşamada gösterilir; diğer aşamalarda hafızadan okunur
    if aktif_asama == 1:
        girilen = st.text_input(
            "İncelenecek Açık Metin (Örn: 1 blokluk kısa metin, maks. 64 karakter)",
            value=str(st.session_state["trace_text_val"]),
            max_chars=64,
            key="trace_text_widget",
            on_change=trace_text_degisti,
        )
        st.session_state["trace_text_val"] = str(girilen or "")

    iz_metin = str(st.session_state["trace_text_val"])

    if not iz_metin:
        st.warning("Adımları incelemek için 1. aşamadan kısa bir açık metin gir.")
    else:
        iz = sifreleyici.tam_iz_olustur(iz_metin.encode("utf-8"), iv=aktif_iv_bytelar)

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
                "Sabit 4×4 Hill Matrisinin mod 256 Üzerinde Tersinirlik Doğrulaması",
                "Sabit A Matrisi · ebob(det(A), 256) = 1",
                "#FB7185",
                "rgba(251,113,133,0.16)",
            )
            render_html(f"""
            <div class="formula-callout">
            • <b>Tersinirlik Şartı (mod 256):</b> Bir matrisin mod 256'da tersinir olması için determinantının 256 ile aralarında asal (tek sayı) olması gerekir.<br/>
            • <b>Determinant Hesabı:</b> det(A) = <span class="mono">{hb['det_tam']} ≡ {hb['det_mod256']} (mod 256)</span> ve <span class="mono">ebob({hb['det_mod256']}, 256) = 1</span> olduğu için modüler tersi <span class="mono">det(A)⁻¹ ≡ {hb['det_ters']} (mod 256)</span> bulunur.<br/>
            • <b>Birim Matris Doğrulaması:</b> Sabit A matrisi ile ters matris A⁻¹'in mod 256 çarpımı <span class="mono">A · A⁻¹ ≡ I₄ (mod 256)</span> aşağıda doğrulanmıştır.
            </div>
            """)
            render_eq_strip_static([
                mat4_static_card("Sabit Matris A", "Şifreleme Matrisi", sifreleyici.A, "#FB7185", bicim),
                "·",
                mat4_static_card("Ters Matris A⁻¹", "mod 256 Tersi", sifreleyici.A_ters, "#34D399", bicim),
                "=",
                mat4_static_card("Birim Matris I₄", "Doğrulama (mod 256)", hb["dogrulama"], "#22D3EE", "dec"),
            ])

            render_step_connector(f"▼ Bölüm B: 128-Bit LFSR ile {tur_sayisi} Adet 4×4 Anahtar Matrisinin Üretimi")

            render_step_header(
                "BÖLÜM B",
                f"128-Bit İlkel Polinomlu LFSR (K₁ .. K{tur_sayisi})",
                "Animasyonlu Geri Besleme + B₁ ⊕ B₁₆",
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
                width="stretch",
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
                width="stretch",
                on_click=asama_sec,
                args=(aktif_asama + 1,),
                key="btn_stage_next",
            )

# =============================================================================
# SAYFA 3: KRİPTOANALİZ VE İSTATİSTİKSEL TESTLER (GRAFİKSİZ)
# =============================================================================

elif aktif_sayfa == "test":
    from kriptanaliz import guvenlik_testleri_sayfasini_ciz
    guvenlik_testleri_sayfasini_ciz(sifreleyici, hill_tuple, lfsr_hex, tur_sayisi)
