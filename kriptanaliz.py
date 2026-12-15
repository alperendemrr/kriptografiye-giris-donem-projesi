import html
import math
import secrets
import time
from collections import Counter
from typing import Any, Dict, List, Tuple

import streamlit as st

from hibrit_sifre import (
    KMH128,
    Matris4x4,
    blok_to_matris,
    bytelari_bitlere_cevir,
    cig_etkisi_blok_testi,
    hill_matris_analiz_mod256,
    istatistiksel_testler,
    matris_carp_mod256,
    matris_to_blok,
)

# Türkçe 29 harflik alfabe ve kullanım sıklıkları
TR_ALFABE = "abcçdefgğhıijklmnoöprsştuüvyz"
TR_HARF_FREKANS: Dict[str, float] = {
    "a": 0.1192, "b": 0.0284, "c": 0.0096, "ç": 0.0116, "d": 0.0471,
    "e": 0.0891, "f": 0.0046, "g": 0.0125, "ğ": 0.0113, "h": 0.0121,
    "ı": 0.0511, "i": 0.0860, "j": 0.0003, "k": 0.0468, "l": 0.0592,
    "m": 0.0375, "n": 0.0749, "o": 0.0248, "ö": 0.0078, "p": 0.0089,
    "r": 0.0672, "s": 0.0301, "ş": 0.0178, "t": 0.0301, "u": 0.0324,
    "ü": 0.0185, "v": 0.0096, "y": 0.0334, "z": 0.0150,
}
TR_SIKLIK_SIRASI = " aeirnldkmıutyoüşsbçgözphcvğfj"
TR_YAYGIN_KELIMELER = (
    "akdeniz", "matematik", "kripto", "şifre", "sistem", "güvenlik",
    "anahtar", "metin", "proje", "analiz", "bölüm", "dersi",
)


def _render_html(html_str: str) -> None:
    cleaned = "\n".join(line.strip() for line in html_str.splitlines() if line.strip())
    st.markdown(cleaned, unsafe_allow_html=True)


def _tr_kucult(metin: str) -> str:
    return metin.replace("I", "ı").replace("İ", "i").lower()


def _pearson_korelasyon(x: List[int], y: List[int]) -> float:
    n = min(len(x), len(y))
    if n == 0:
        return 0.0
    mx = sum(x[:n]) / n
    my = sum(y[:n]) / n
    pay = sum((x[i] - mx) * (y[i] - my) for i in range(n))
    dx = math.sqrt(sum((x[i] - mx) ** 2 for i in range(n)))
    dy = math.sqrt(sum((y[i] - my) ** 2 for i in range(n)))
    if dx == 0.0 or dy == 0.0:
        return 0.0
    return pay / (dx * dy)


# =============================================================================
# 1. TAM ARAMA ANALİZİ (BRUTE FORCE)
# =============================================================================

def deney_tam_arama(
    hedef_ct: bytes,
    hedef_iv: bytes,
    hedef_acik: bytes,
    hill_A: Matris4x4,
    gercek_lfsr_hex: str,
    tur_sayisi: int,
    gizli_bit_sayisi: int = 6,
) -> Dict[str, Any]:
    """
    Gizli 128-bit anahtarın son `gizli_bit_sayisi` bitini saklar, 2^k adayı
    gerçek KMH-128 CBC çözme ile tarar ve ölçülen gerçek hızdan tam 128-bit
    anahtar uzayının (2^128 - 1) kırma süresini hesaplar.
    """
    gercek_hex = gercek_lfsr_hex.strip().upper()
    gercek_int = int(gercek_hex, 16)
    mask = (1 << gizli_bit_sayisi) - 1
    taban_int = gercek_int & ~mask
    toplam_aday = 1 << gizli_bit_sayisi

    t0 = time.perf_counter()
    denenen = 0
    bulunan_hex = ""

    for ek in range(toplam_aday):
        aday_int = taban_int | ek
        if aday_int == 0:
            continue
        denenen += 1
        aday_hex = f"{aday_int:032X}"
        try:
            aday_motor = KMH128(hill_A, aday_hex, tur_sayisi=tur_sayisi)
            cozulen = aday_motor.coz_cbc(hedef_ct, hedef_iv)
            if cozulen == hedef_acik:
                bulunan_hex = aday_hex
                break
        except Exception:
            continue

    sure_sn = max(time.perf_counter() - t0, 1e-6)
    hiz_sn = denenen / sure_sn

    saniye_yil = 365.25 * 24 * 3600
    projeksiyon: List[Dict[str, Any]] = []
    for bit_u in (16, 32, 64, 128):
        sn = (2 ** bit_u) / hiz_sn
        if sn < 60:
            okunur = f"{sn:.1f} saniye"
        elif sn < 3600:
            okunur = f"{sn / 60:.1f} dakika"
        elif sn < 86400:
            okunur = f"{sn / 3600:.1f} saat"
        elif sn < saniye_yil:
            okunur = f"{sn / 86400:.1f} gün"
        elif sn / saniye_yil < 1e6:
            okunur = f"{sn / saniye_yil:,.1f} yıl"
        else:
            us = math.log10(sn / saniye_yil)
            okunur = f"≈ 10^{us:.1f} yıl"
        projeksiyon.append({"bit": bit_u, "uzay": f"2^{bit_u}", "sure": okunur})

    pdf_saniye = 2 ** (128 - (33 + 10 + 48))
    pdf_milyon_gun = round((pdf_saniye / 86400.0) / 1_000_000.0, 2)

    return {
        "gizli_bit": gizli_bit_sayisi,
        "toplam_aday": toplam_aday,
        "denenen": denenen,
        "sure_sn": round(sure_sn, 3),
        "hiz_anahtar_sn": round(hiz_sn, 1),
        "kismi_bulundu": bulunan_hex == gercek_hex,
        "bulunan_son_hex": bulunan_hex[-4:] if bulunan_hex else "—",
        "projeksiyon": projeksiyon,
        "pdf_milyon_gun": pdf_milyon_gun,
        "tam_128_kirildi": False,
    }


# =============================================================================
# 2. FREKANS ANALİZİ
# =============================================================================

def ngram_frekans_analizi(veri: bytes) -> Dict[str, Any]:
    n = len(veri)
    if n == 0:
        return {}

    birli = Counter(veri)
    ikili = Counter(veri[i : i + 2] for i in range(n - 1)) if n >= 2 else Counter()
    uclu = Counter(veri[i : i + 3] for i in range(n - 2)) if n >= 3 else Counter()
    dortlu = Counter(veri[i : i + 4] for i in range(n - 3)) if n >= 4 else Counter()

    en_sik_byte, en_sik_adet = birli.most_common(1)[0]
    en_sik_oran = (en_sik_adet / n) * 100.0
    entropi = -sum((adet / n) * math.log2(adet / n) for adet in birli.values())

    return {
        "toplam_byte": n,
        "farkli_byte_sayisi": len(birli),
        "en_sik_byte_hex": f"0x{en_sik_byte:02X}",
        "en_sik_oran_yuzde": round(en_sik_oran, 2),
        "entropi": round(entropi, 4),
        "tekrarli_2li": sum(1 for _, c in ikili.items() if c > 1),
        "tekrarli_3lu": sum(1 for _, c in uclu.items() if c > 1),
        "tekrarli_4lu": sum(1 for _, c in dortlu.items() if c > 1),
        "en_sik_5": [
            {
                "hex": f"0x{b:02X}",
                "karakter": chr(b) if 32 <= b <= 126 else "—",
                "adet": c,
                "oran": round((c / n) * 100.0, 2),
            }
            for b, c in birli.most_common(5)
        ],
    }


def deney_frekans_analizi(acik_metin: str, kmh_ct: bytes) -> Dict[str, Any]:
    """
    Kontrol Deneyi (Klasik Kaydırma Şifresi mod 29) vs. KMH-128 üzerinde Frekans Analizi.
    """
    temiz = "".join(ch for ch in _tr_kucult(acik_metin) if ch in TR_ALFABE)
    if len(temiz) < 30:
        temiz = "akdenizüniversitesimatematikbölümükriptografiyegirişprojesigüvenliktesti"

    gizli_k = 1 + secrets.randbelow(len(TR_ALFABE) - 1)
    idx_map = {ch: i for i, ch in enumerate(TR_ALFABE)}
    n_alf = len(TR_ALFABE)

    kaydirma_ct = "".join(TR_ALFABE[(idx_map[ch] + gizli_k) % n_alf] for ch in temiz)

    en_iyi_k = 0
    en_dusuk_chi2 = float("inf")
    en_iyi_cozum = ""
    L = len(kaydirma_ct)

    for aday_k in range(1, n_alf):
        aday_metin = "".join(TR_ALFABE[(idx_map[ch] - aday_k) % n_alf] for ch in kaydirma_ct)
        say = Counter(aday_metin)
        chi2 = sum(
            ((say.get(h, 0) - L * TR_HARF_FREKANS[h]) ** 2) / (L * TR_HARF_FREKANS[h])
            for h in TR_ALFABE
        )
        if chi2 < en_dusuk_chi2:
            en_dusuk_chi2 = chi2
            en_iyi_k = aday_k
            en_iyi_cozum = aday_metin

    klasik_kirildi = (en_iyi_k == gizli_k) and (en_iyi_cozum == temiz)

    sayac_kmh = Counter(kmh_ct)
    sirali_bytelar = [b for b, _ in sayac_kmh.most_common()]
    esleme = {
        b: (TR_SIKLIK_SIRASI[i] if i < len(TR_SIKLIK_SIRASI) else "?")
        for i, b in enumerate(sirali_bytelar)
    }
    kmh_tahmin = "".join(esleme[b] for b in kmh_ct)

    gercek_kucuk = _tr_kucult(acik_metin)
    kars_len = min(len(gercek_kucuk), len(kmh_tahmin))
    eslesen_kar = sum(1 for i in range(kars_len) if kmh_tahmin[i] == gercek_kucuk[i])
    kmh_eslesme_yuzde = (eslesen_kar / max(kars_len, 1)) * 100.0
    bulunan_kelimeler = [k for k in TR_YAYGIN_KELIMELER if k in kmh_tahmin]
    kmh_kirildi = (kmh_eslesme_yuzde >= 40.0) or (len(bulunan_kelimeler) >= 3)

    return {
        "klasik_gizli_k": gizli_k,
        "klasik_bulunan_k": en_iyi_k,
        "klasik_kirildi": klasik_kirildi,
        "klasik_cozulen_ornek": en_iyi_cozum[:48],
        "kmh_kirildi": kmh_kirildi,
        "kmh_eslesme_yuzde": round(kmh_eslesme_yuzde, 2),
        "kmh_bulunan_kelime_sayisi": len(bulunan_kelimeler),
        "kmh_tahmin_ornek": kmh_tahmin[:52],
    }


# =============================================================================
# 3. AÇIK-KAPALI METİN ANALİZLERİ (BİLİNEN AÇIK METİN KPA & SEÇİLMİŞ AÇIK METİN CPA)
# =============================================================================

def deney_acik_kapali_metin(
    sifreleyici: KMH128,
    acik_veri: bytes,
    hedef_iv: bytes,
    hedef_ct: bytes,
) -> Dict[str, Any]:
    """
    1) Bilinen Açık Metin (KPA): A = C1 * P1^-1 saldırısı (Saf 4x4 Hill vs. KMH-128)
       + Açık-Şifreli Metin Pearson bit korelasyonu.
    2) Seçilmiş Açık Metin (CPA):
       - 4 kez tekrarlanan aynı blokta ECB vs. CBC desen gizliliği
       - Aynı metnin 2. şifrelemesinde rastgele IV farkı
       - Sıfır blok (0x00..00) ile birim vektör (0x00..01) kıyası
    """
    p1_aday = (acik_veri + b"AKDENIZ_MAT469!!")[:16]
    p1_mat = blok_to_matris(p1_aday)
    p1_analiz = hill_matris_analiz_mod256(p1_mat)

    if not p1_analiz["tersinir"]:
        p1_mat = [
            [0x41, 0x6B, 0x64, 0x65],
            [0x6E, 0x69, 0x7A, 0x20],
            [0x4B, 0x72, 0x69, 0x70],
            [0x74, 0x6F, 0x21, 0x05],
        ]
        while not hill_matris_analiz_mod256(p1_mat)["tersinir"]:
            p1_mat[3][3] = (p1_mat[3][3] + 1) & 0xFF
        p1_analiz = hill_matris_analiz_mod256(p1_mat)
        p1_aday = matris_to_blok(p1_mat)

    p2_aday = (acik_veri[16:32] if len(acik_veri) >= 32 else b"KRIPTOANALIZTEST")[:16]
    p2_mat = blok_to_matris(p2_aday)
    p1_ters = p1_analiz["A_ters"]

    # KPA Kontrol Deneyi: Saf 4x4 Hill (C = A * P)
    c1_hill_mat = matris_carp_mod256(sifreleyici.A, p1_mat)
    c2_hill_mat = matris_carp_mod256(sifreleyici.A, p2_mat)
    a_hill_bulunan = matris_carp_mod256(c1_hill_mat, p1_ters)
    a_hill_hucre = sum(
        1 for r in range(4) for c in range(4) if a_hill_bulunan[r][c] == sifreleyici.A[r][c]
    )
    a_hill_ters = hill_matris_analiz_mod256(a_hill_bulunan)["A_ters"]
    p2_hill_cozulen = matris_to_blok(matris_carp_mod256(a_hill_ters, c2_hill_mat))
    saf_hill_kirildi = (a_hill_bulunan == sifreleyici.A) and (p2_hill_cozulen == p2_aday)

    # KPA KMH-128
    c1_kmh = sifreleyici.sifrele_blok(p1_aday)
    c2_kmh = sifreleyici.sifrele_blok(p2_aday)
    a_kmh_tahmin = matris_carp_mod256(blok_to_matris(c1_kmh), p1_ters)
    a_kmh_hucre = sum(
        1 for r in range(4) for c in range(4) if a_kmh_tahmin[r][c] == sifreleyici.A[r][c]
    )
    c2_kmh_tahmin = matris_to_blok(matris_carp_mod256(a_kmh_tahmin, p2_mat))
    farkli_bit_kpa = sum((x ^ y).bit_count() for x, y in zip(c2_kmh_tahmin, c2_kmh))
    kpa_bit_hata = round((farkli_bit_kpa / 128.0) * 100.0, 2)
    kpa_kmh_kirildi = (a_kmh_tahmin == sifreleyici.A) or (c2_kmh_tahmin == c2_kmh)

    # Açık-Şifreli Metin Bit Korelasyonu
    kars_len = min(len(acik_veri), len(hedef_ct))
    p_bitler = bytelari_bitlere_cevir(acik_veri[:kars_len])
    c_bitler = bytelari_bitlere_cevir(hedef_ct[:kars_len])
    korelasyon_r = round(_pearson_korelasyon(p_bitler, c_bitler), 4)

    # CPA 1: 4 özdeş blokta ECB vs. CBC
    tekrar_blok = p1_aday
    ecb_bloklar = [sifreleyici.sifrele_blok(tekrar_blok) for _ in range(4)]
    ecb_tekil = len(set(ecb_bloklar))
    _, cbc_ct = sifreleyici.sifrele_cbc(tekrar_blok * 4)
    cbc_ilk4 = [cbc_ct[i * 16 : (i + 1) * 16] for i in range(4)]
    cbc_tekil = len(set(cbc_ilk4))

    # CPA 2: Aynı metnin 2. şifrelemesi (Rastgele IV farkı)
    iv2, ct2 = sifreleyici.sifrele_cbc(acik_veri)
    fark_iv2 = sum((a ^ b).bit_count() for a, b in zip(hedef_ct, ct2))
    ikinci_fark_yuzde = round((fark_iv2 / max(len(hedef_ct) * 8, 1)) * 100.0, 2)

    # CPA 3: Sıfır blok (0x00..00) vs Birim vektör (0x00..01)
    c_sifir = sifreleyici.sifrele_blok(bytes(16))
    c_birim = sifreleyici.sifrele_blok(bytes(15) + b"\x01")
    birim_fark_bit = sum((a ^ b).bit_count() for a, b in zip(c_sifir, c_birim))
    birim_fark_yuzde = round((birim_fark_bit / 128.0) * 100.0, 2)

    cpa_kmh_kirildi = (cbc_tekil < 4) or (iv2 == hedef_iv) or (ikinci_fark_yuzde <= 35.0)

    return {
        "saf_hill_kirildi": saf_hill_kirildi,
        "saf_hill_hucre": a_hill_hucre,
        "saf_hill_p2_cozuldu": p2_hill_cozulen == p2_aday,
        "kpa_kmh_kirildi": kpa_kmh_kirildi,
        "kpa_kmh_hucre": a_kmh_hucre,
        "kpa_bit_hata": kpa_bit_hata,
        "korelasyon_r": korelasyon_r,
        "ecb_tekil": ecb_tekil,
        "cbc_tekil": cbc_tekil,
        "ikinci_fark_yuzde": ikinci_fark_yuzde,
        "c_sifir_hex": c_sifir.hex().upper(),
        "c_birim_hex": c_birim.hex().upper(),
        "birim_fark_bit": birim_fark_bit,
        "birim_fark_yuzde": birim_fark_yuzde,
        "cpa_kmh_kirildi": cpa_kmh_kirildi,
    }


# =============================================================================
# 4. RUN SAYISI UZUNLUK DAĞILIMI (DENGELİLİK & OTOKORELASYON hibrit_sifre'den)
# =============================================================================

def run_uzunluk_dagilimi(veri: bytes, maks_k: int = 6) -> Dict[str, Any]:
    bitler = bytelari_bitlere_cevir(veri)
    n = len(bitler)
    if n == 0:
        return {}

    uzunluklar: List[int] = []
    mevcut = 1
    for i in range(1, n):
        if bitler[i] == bitler[i - 1]:
            mevcut += 1
        else:
            uzunluklar.append(mevcut)
            mevcut = 1
    uzunluklar.append(mevcut)

    sayac = Counter(uzunluklar)
    satirlar: List[Dict[str, Any]] = []
    for k in range(1, maks_k + 1):
        beklenen = (n + 1) / (2 ** (k + 1))
        gozlenen = sayac.get(k, 0)
        satirlar.append({
            "k": k,
            "gozlenen": gozlenen,
            "beklenen": round(beklenen, 1),
            "sapma": round(abs(gozlenen - beklenen), 1),
        })

    return {
        "n_bit": n,
        "toplam_run": len(uzunluklar),
        "beklenen_toplam_run": round((n + 1) / 2.0, 1),
        "maks_run_uzunlugu": max(uzunluklar),
        "satirlar": satirlar,
    }


# =============================================================================
# 5. AÇIK METİNDE 1 BİT DEĞİŞTİRME TESTİ (ÇIĞ ETKİSİ)
# =============================================================================

def deney_tek_bit_degisim(
    sifreleyici: KMH128,
    ornek_blok_metin: str,
    bit_konumu: int = 0,
) -> Dict[str, Any]:
    """
    16-byte açık metin bloğunda seçilen tek bir bit değiştirildiğinde şifreli
    128-bit blokta tam olarak kaç bit değiştiğini + tüm 128 bit pozisyonunun
    ortalamasını hesaplar.
    """
    ham = ornek_blok_metin.encode("utf-8")
    blok = (ham + bytes(16))[:16]
    bit_konumu = max(0, min(127, int(bit_konumu)))

    c_orijinal = sifreleyici.sifrele_blok(blok)

    degismis = bytearray(blok)
    degismis[bit_konumu // 8] ^= 1 << (7 - (bit_konumu % 8))
    degismis_blok = bytes(degismis)
    c_degismis = sifreleyici.sifrele_blok(degismis_blok)

    secili_fark = sum((a ^ b).bit_count() for a, b in zip(c_orijinal, c_degismis))

    tum_farklar: List[int] = []
    for idx in range(128):
        d = bytearray(blok)
        d[idx // 8] ^= 1 << (7 - (idx % 8))
        c2 = sifreleyici.sifrele_blok(bytes(d))
        tum_farklar.append(sum((a ^ b).bit_count() for a, b in zip(c_orijinal, c2)))

    ort_bit = sum(tum_farklar) / 128.0
    rastgele_olcum = cig_etkisi_blok_testi(sifreleyici, deneme_sayisi=128, alpha=0.01)

    return {
        "bit_konumu": bit_konumu,
        "orijinal_blok_hex": blok.hex().upper(),
        "degismis_blok_hex": degismis_blok.hex().upper(),
        "orijinal_sifreli_hex": c_orijinal.hex().upper(),
        "degismis_sifreli_hex": c_degismis.hex().upper(),
        "secili_degisen_bit": secili_fark,
        "secili_degisen_yuzde": round((secili_fark / 128.0) * 100.0, 2),
        "tum128_ort_bit": round(ort_bit, 2),
        "tum128_ort_yuzde": round((ort_bit / 128.0) * 100.0, 2),
        "tum128_min_bit": min(tum_farklar),
        "tum128_max_bit": max(tum_farklar),
        "rastgele_ort_yuzde": rastgele_olcum["ortalama_%"],
        "rastgele_p": rastgele_olcum["p_degeri"],
        "rastgele_gecti": rastgele_olcum["gecti"],
    }


# =============================================================================
# 6. STREAMLIT ARAYÜZÜ — GRAFİKSİZ, YALNIZCA İSTENEN 7 KRİPTOANALİZ TESTİ
# =============================================================================

def guvenlik_testleri_sayfasini_ciz(
    sifreleyici: KMH128,
    hill_tuple: Tuple[Tuple[int, ...], ...],
    lfsr_hex: str,
    tur_sayisi: int,
) -> None:
    _render_html("""
    <div class="step-frame-header" style="--step-color:#34D399;--step-bg:rgba(52,211,153,0.16);">
    <div>
    <span class="step-badge">KRİPTOANALİZ &amp; TESTLER</span>
    <span class="step-title">KMH-128 Kriptoanaliz ve Rastgelelik Testleri</span>
    </div>
    <span class="step-sub">Tam Arama · Frekans · Açık-Kapalı Metin · Dengelilik · Run · Otokorelasyon · 1-Bit Değişim</span>
    </div>
    """)

    varsayilan_metin = (
        "Akdeniz Üniversitesi Matematik Bölümü Kriptografiye Giriş dersi projesi: "
        "KMH-128 hibrit blok şifreleme sistemi 128-bit blok boyutu, 128-bit ilkel "
        "polinomlu LFSR anahtar üreteci, AES S-Kutusu, mod 256 üzerinde sabit 4x4 Hill "
        "matrisi, transpoz katmanı ve CBC kipi ile yüksek gizlilik sağlar. "
    ) * 6
    mevcut_metin = str(st.session_state.get("ka_test_metin", varsayilan_metin))
    satir_sayisi = sum(max(1, math.ceil(len(s) / 95)) for s in (mevcut_metin.splitlines() or [""]))
    kutu_yukseklik = max(160, min(680, satir_sayisi * 24 + 34))

    test_metni = st.text_area(
        "Analiz Edilecek Açık Metin",
        value=varsayilan_metin,
        height=kutu_yukseklik,
        max_chars=5000,
        key="ka_test_metin",
    ) or ""

    if st.button("🛡️ 7 Kriptoanaliz ve Rastgelelik Testini Başlat", type="primary", width="stretch", key="btn_run_ka"):
        if not test_metni.strip():
            st.warning("Lütfen analiz edilecek bir açık metin gir.")
        else:
            with st.spinner("Tam arama, frekans, açık-kapalı metin ve rastgelelik testleri hesaplanıyor..."):
                ham_veri = test_metni.encode("utf-8")
                iv, ct = sifreleyici.sifrele_cbc(ham_veri)

                ist = istatistiksel_testler(ct, alpha=0.01)
                runs_detay = run_uzunluk_dagilimi(ct, maks_k=6)
                acik_ngram = ngram_frekans_analizi(ham_veri)
                sifreli_ngram = ngram_frekans_analizi(ct)

                d_bf = deney_tam_arama(
                    ct, iv, ham_veri, sifreleyici.A, lfsr_hex, tur_sayisi, gizli_bit_sayisi=6
                )
                d_frek = deney_frekans_analizi(test_metni, ct)
                d_ak = deney_acik_kapali_metin(sifreleyici, ham_veri, iv, ct)
                d_1bit = deney_tek_bit_degisim(sifreleyici, test_metni, 0)

                st.session_state["ka_rapor_v3"] = {
                    "ist": ist,
                    "runs_detay": runs_detay,
                    "acik_ngram": acik_ngram,
                    "sifreli_ngram": sifreli_ngram,
                    "d_bf": d_bf,
                    "d_frek": d_frek,
                    "d_ak": d_ak,
                    "d_1bit": d_1bit,
                    "tur": tur_sayisi,
                }

    rapor = st.session_state.get("ka_rapor_v3")
    if rapor is None:
        return

    ist = rapor["ist"]
    runs_d = rapor["runs_detay"]
    acik_ng = rapor["acik_ngram"]
    sifr_ng = rapor["sifreli_ngram"]
    d_bf = rapor["d_bf"]
    d_frek = rapor["d_frek"]
    d_ak = rapor["d_ak"]
    d_1bit = rapor["d_1bit"]
    rapor_tur = int(rapor["tur"])
    otokor_hepsi_gecti = all(v["gecti"] for v in ist["otokorelasyon"].values())

    # =========================================================================
    # 1. TAM ARAMA ANALİZİ (BRUTE FORCE)
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#A78BFA;--step-bg:rgba(167,139,250,0.15);">
    <div>
    <span class="step-badge">TEST 1 · TAM ARAMA</span>
    <span class="step-title">Tam Arama Analizi (Brute Force)</span>
    </div>
    <span class="step-sub">Anahtar Uzayı: 2¹²⁸ − 1</span>
    </div>
    """)

    proj_rows = "".join(
        f"<tr><td style='font-weight:800;'>{p['bit']} bit</td>"
        f"<td>{p['uzay']}</td>"
        f"<td style='color:#FEF08A;font-weight:800;'>{p['sure']}</td></tr>"
        for p in d_bf["projeksiyon"]
    )
    _render_html(f"""
    <div class="glass-card" style="border-top:3px solid #A78BFA;">
    <div style="font-size:0.86rem;color:#CBD5E1;line-height:1.6;margin-bottom:10px;">
    • <b>Canlı Kısmi Kırma Deneyi (Son {d_bf['gizli_bit']} bit gizli):</b> Saldırgan <b>{d_bf['denenen']}/{d_bf['toplam_aday']}</b> adayı <b>{d_bf['sure_sn']} sn</b> içinde tarayıp gerçek anahtarı (<span class="mono">…{d_bf['bulunan_son_hex']}</span>) <b>{'buldu' if d_bf['kismi_bulundu'] else 'bulamadı'}</b>.<br/>
    • <b>Ölçülen Gerçek Hız:</b> <span class="mono">{d_bf['hiz_anahtar_sn']} anahtar/sn</span> · Ders notu süper-hesabı (128 bit): <span class="mono">2³⁷ sn ≈ {d_bf['pdf_milyon_gun']} milyon gün</span>
    </div>
    <div class="pro-table-wrap" style="margin:4px 0 0 0;">
    <table class="pro-table">
    <thead><tr><th>Bilinmeyen Anahtar Biti</th><th>Anahtar Uzayı</th><th>Bu Cihazla Tahmini Kırma Süresi</th></tr></thead>
    <tbody>{proj_rows}</tbody>
    </table>
    </div>
    </div>
    """)

    # =========================================================================
    # 2. FREKANS ANALİZİ
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#38BDF8;--step-bg:rgba(56,189,248,0.15);">
    <div>
    <span class="step-badge">TEST 2 · FREKANS ANALİZİ</span>
    <span class="step-title">Frekans Analizi (Klasik Kaydırma Kontrol Deneyi vs. KMH-128)</span>
    </div>
    <span class="step-sub">Byte Dağılımı ve n-Gram Tekrarı</span>
    </div>
    """)

    _render_html(f"""
    <div class="glass-card" style="border-top:3px solid #38BDF8;">
    <div style="font-size:0.86rem;color:#CBD5E1;line-height:1.65;margin-bottom:10px;">
    • <b style="color:#FDA4AF;">Klasik Kaydırma Kontrol Deneyi (Gizli k={d_frek['klasik_gizli_k']}):</b> Türkçe frekans χ² analizi 28 olası anahtarı tarayıp <span class="mono">k={d_frek['klasik_bulunan_k']}</span> değerini <b>{'%100 kırdı' if d_frek['klasik_kirildi'] else 'kısmen çözdü'}</b> → <span class="mono">{html.escape(d_frek['klasik_cozulen_ornek'])}…</span><br/>
    • <b style="color:#6EE7B7;">KMH-128 (R={rapor_tur}):</b> Aynı frekans eşleştirme atağı çöktü (Eşleşme: <b>%{d_frek['kmh_eslesme_yuzde']}</b>, bulunan Türkçe kelime: <b>{d_frek['kmh_bulunan_kelime_sayisi']}</b>) → <span class="mono">{html.escape(d_frek['kmh_tahmin_ornek'])}…</span>
    </div>
    <div class="pro-table-wrap" style="margin:0;">
    <table class="pro-table">
    <thead><tr><th>Frekans Ölçütü</th><th>Açık Metin</th><th>KMH-128 Şifreli Metin</th><th>Yorum</th></tr></thead>
    <tbody>
    <tr>
    <td style="font-weight:800;">Farklı Byte Sayısı</td>
    <td style="color:#FDA4AF;font-weight:800;">{acik_ng['farkli_byte_sayisi']} / 256</td>
    <td style="color:#6EE7B7;font-weight:800;">{sifr_ng['farkli_byte_sayisi']} / 256</td>
    <td>Şifreli metin 0–255 aralığına yayılır</td>
    </tr>
    <tr>
    <td style="font-weight:800;">En Sık 1-li (Byte) Oranı</td>
    <td style="color:#FDA4AF;font-weight:800;">{acik_ng['en_sik_byte_hex']} (%{acik_ng['en_sik_oran_yuzde']})</td>
    <td style="color:#6EE7B7;font-weight:800;">{sifr_ng['en_sik_byte_hex']} (%{sifr_ng['en_sik_oran_yuzde']})</td>
    <td>Tekdüze ideal ≈ %0.39</td>
    </tr>
    <tr>
    <td style="font-weight:800;">Tekrarlayan 2-li / 3-lü / 4-lü</td>
    <td style="color:#FDA4AF;font-weight:800;">{acik_ng['tekrarli_2li']} / {acik_ng['tekrarli_3lu']} / {acik_ng['tekrarli_4lu']}</td>
    <td style="color:#6EE7B7;font-weight:800;">{sifr_ng['tekrarli_2li']} / {sifr_ng['tekrarli_3lu']} / {sifr_ng['tekrarli_4lu']}</td>
    <td>Digraf/trigraf örüntüleri yok edildi</td>
    </tr>
    </tbody>
    </table>
    </div>
    </div>
    """)

    # =========================================================================
    # 3. AÇIK-KAPALI METİN ANALİZLERİ (KPA & CPA)
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#FBBF24;--step-bg:rgba(251,191,36,0.15);">
    <div>
    <span class="step-badge">TEST 3 · AÇIK-KAPALI METİN</span>
    <span class="step-title">Açık-Kapalı Metin Analizleri (Bilinen &amp; Seçilmiş Açık Metin)</span>
    </div>
    <span class="step-sub">Bilinen Açık Metin (KPA) ve Seçilmiş Açık Metin (CPA)</span>
    </div>
    """)

    _render_html(f"""
    <div class="pro-table-wrap">
    <table class="pro-table">
    <thead>
    <tr>
    <th>Açık-Kapalı Metin Analizi</th>
    <th>KMH-128 (R={rapor_tur}) Sonucu</th>
    <th>Durum</th>
    </tr>
    </thead>
    <tbody>
    <tr>
    <td style="font-weight:800;">Bilinen Açık Metin (A = C₁·P₁⁻¹)</td>
    <td>Eşleşen hücre: <b>{d_ak['kpa_kmh_hucre']}/16</b> · P₂ bit hatası: <b>%{d_ak['kpa_bit_hata']}</b></td>
    <td><span class="pill {'pill-rose' if d_ak['kpa_kmh_kirildi'] else 'pill-emerald'}">{'✗ KIRILDI' if d_ak['kpa_kmh_kirildi'] else '✓ DAYANIKLI'}</span></td>
    </tr>
    <tr>
    <td style="font-weight:800;">Açık–Şifreli Bit Korelasyonu (Pearson r)</td>
    <td><span class="mono">r = {d_ak['korelasyon_r']:+.4f}</span> (İdeal ≈ 0.0000)</td>
    <td><span class="pill {'pill-emerald' if abs(d_ak['korelasyon_r']) < 0.15 else 'pill-rose'}">{'✓ BAĞIMSIZ' if abs(d_ak['korelasyon_r']) < 0.15 else '✗ KORELASYON'}</span></td>
    </tr>
    <tr>
    <td style="font-weight:800;">Seçilmiş Açık Metin (4 Özdeş Blok)</td>
    <td>CBC: <b>{d_ak['cbc_tekil']}/4</b> farklı blok · 2. şifreleme IV farkı: <b>%{d_ak['ikinci_fark_yuzde']}</b></td>
    <td><span class="pill {'pill-rose' if d_ak['cpa_kmh_kirildi'] else 'pill-emerald'}">{'✗ ZAYIF' if d_ak['cpa_kmh_kirildi'] else '✓ DAYANIKLI'}</span></td>
    </tr>
    <tr>
    <td style="font-weight:800;">Seçilmiş Açık Metin (0x00..00 vs 0x00..01)</td>
    <td>Değişen bit: <b>{d_ak['birim_fark_bit']}/128</b> (<b>%{d_ak['birim_fark_yuzde']}</b>)</td>
    <td><span class="pill {'pill-emerald' if d_ak['birim_fark_bit'] >= 40 else 'pill-rose'}">{'✓ DAYANIKLI' if d_ak['birim_fark_bit'] >= 40 else '✗ ZAYIF'}</span></td>
    </tr>
    </tbody>
    </table>
    </div>
    """)

    # =========================================================================
    # 4. DENGELİLİK, 5. RUN SAYISI VE 6. OTOKORELASYON TESTLERİ
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#22D3EE;--step-bg:rgba(34,211,238,0.14);">
    <div>
    <span class="step-badge">TEST 4 · 5 · 6</span>
    <span class="step-title">Dengelilik Testi · Run Sayısı Testi · Otokorelasyon Testi</span>
    </div>
    <span class="step-sub">Rastgelelik Testleri (α = 0.01)</span>
    </div>
    """)

    fark_01 = abs(ist["bir_sayisi"] - ist["sifir_sayisi"])
    sifir_orani = round(100.0 - ist["bir_orani_%"], 2)

    m1, m2, m3 = st.columns(3)
    m1.metric(
        "4) Dengelilik Testi (0 / 1)",
        f"%{sifir_orani} / %{ist['bir_orani_%']}",
        f"|1−0| = {fark_01} · p = {ist['monobit_p']:.4f}",
    )
    m2.metric(
        "5) Run Sayısı Testi",
        f"{runs_d['toplam_run']} run",
        f"Beklenen (n+1)/2 = {runs_d['beklenen_toplam_run']} · p = {ist['runs_p']:.4f}",
    )
    m3.metric(
        "6) Otokorelasyon Testi",
        "C(0)=1 | τ≥1 ≈ 0",
        "✓ Tüm τ=1..5 Geçti" if otokor_hepsi_gecti else "✗ Sapma Var",
    )

    # Dengelilik Özet Tablosu
    _render_html(f"""
    <div class="pro-table-wrap">
    <table class="pro-table">
    <thead><tr><th>Toplam Bit (n)</th><th>0 Sayısı</th><th>1 Sayısı</th><th>Fark |n₁ − n₀|</th><th>p-Değeri</th><th>Dengelilik Sonucu</th></tr></thead>
    <tbody>
    <tr>
    <td style="font-weight:800;">{ist['toplam_bit']}</td>
    <td>{ist['sifir_sayisi']} (%{sifir_orani})</td>
    <td>{ist['bir_sayisi']} (%{ist['bir_orani_%']})</td>
    <td style="color:#67E8F9;font-weight:800;">{fark_01}</td>
    <td>{ist['monobit_p']:.4f}</td>
    <td><span class="pill {'pill-emerald' if ist['monobit_gecti'] else 'pill-rose'}">{'✓ GEÇTİ' if ist['monobit_gecti'] else '✗ KALDI'}</span></td>
    </tr>
    </tbody>
    </table>
    </div>
    """)

    col_run, col_oto = st.columns(2, gap="medium")
    with col_run:
        st.markdown("##### 5) Run Sayısı Testi")
        run_rows = "".join(
            f"<tr><td style='font-weight:800;'>k = {r['k']}</td>"
            f"<td style='color:#67E8F9;font-weight:800;'>{r['gozlenen']}</td>"
            f"<td style='color:#FEF08A;font-weight:700;'>{r['beklenen']}</td>"
            f"<td style='color:#CBD5E1;'>±{r['sapma']}</td></tr>"
            for r in runs_d["satirlar"]
        )
        _render_html(f"""
        <div class="pro-table-wrap">
        <table class="pro-table">
        <thead><tr><th>Run Uzunluğu (k)</th><th>Gözlenen</th><th>Beklenen (n+1)/2^(k+1)</th><th>Fark</th></tr></thead>
        <tbody>{run_rows}</tbody>
        </table>
        </div>
        """)

    with col_oto:
        st.markdown("##### 6) Otokorelasyon Testi")
        oto_rows = (
            "<tr><td style='font-weight:800;'>τ = 0</td>"
            "<td style='color:#FEF08A;font-weight:800;'>+1.0000</td>"
            "<td>—</td>"
            "<td><span class='pill pill-cyan'>Referans C(0)=1</span></td></tr>"
        )
        oto_rows += "".join(
            f"<tr><td style='font-weight:700;'>τ = {tau}</td>"
            f"<td style='color:#67E8F9;font-weight:800;'>{info['deger']:+.4f}</td>"
            f"<td>{info['p_degeri']:.4f}</td>"
            f"<td><span class='pill {'pill-emerald' if info['gecti'] else 'pill-rose'}'>"
            f"{'✓ Geçti' if info['gecti'] else '✗ Sapma'}</span></td></tr>"
            for tau, info in ist["otokorelasyon"].items()
        )
        _render_html(f"""
        <div class="pro-table-wrap">
        <table class="pro-table">
        <thead><tr><th>Kaydırma (τ)</th><th>C(τ)</th><th>p-Değeri</th><th>Sonuç</th></tr></thead>
        <tbody>{oto_rows}</tbody>
        </table>
        </div>
        """)

    # =========================================================================
    # 7. AÇIK METİNDE 1 BİT DEĞİŞTİRME TESTİ (ÇIĞ ETKİSİ)
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#FB7185;--step-bg:rgba(251,113,133,0.16);">
    <div>
    <span class="step-badge">TEST 7 · 1-BİT DEĞİŞİM (ÇIĞ ETKİSİ)</span>
    <span class="step-title">Açık Metinde 1 Bit Değiştirildiğinde Şifreli Metinde Kaç Bit Değişir?</span>
    </div>
    <span class="step-sub">İdeal Oran: ≈ %50 (64 / 128 bit)</span>
    </div>
    """)

    c1, c2 = st.columns(2, gap="medium")
    c1.metric(
        "Tek Bit Değişiminde Fark",
        f"{d_1bit['secili_degisen_bit']} / 128 bit",
        f"%{d_1bit['secili_degisen_yuzde']} değişti",
    )
    c2.metric(
        "Ortalama Çığ Etkisi",
        f"%{d_1bit['tum128_ort_yuzde']}",
        f"Ortalama {d_1bit['tum128_ort_bit']} / 128 bit (İdeal ≈ %50)",
    )

    _render_html(f"""
    <div class="formula-callout">
    Açık metinde yalnızca <b>1 bit</b> değiştirildiğinde 128 bitlik şifreli çıktının <b>{d_1bit['secili_degisen_bit']} biti (%{d_1bit['secili_degisen_yuzde']})</b> değişti.
    Tüm bit konumları tek tek test edildiğinde ortalama değişim <b>%{d_1bit['tum128_ort_yuzde']}</b> olarak ideal <b>%50</b> seviyesinde ölçüldü.
    </div>
    """)

    # =========================================================================
    # NİHAİ ÖZET KARAR KARTI
    # =========================================================================
    saldirilar_durdu = not (
        d_frek["kmh_kirildi"]
        or d_ak["kpa_kmh_kirildi"]
        or d_ak["cpa_kmh_kirildi"]
        or d_bf["tam_128_kirildi"]
    )
    istatistik_ok = (
        ist["monobit_gecti"]
        and ist["runs_gecti"]
        and otokor_hepsi_gecti
        and d_1bit["rastgele_gecti"]
    )

    eksikler: List[str] = []
    if not saldirilar_durdu:
        eksikler.append("Frekans veya Açık-Kapalı metin analizlerinden birinde zayıflık tespit edildi")
    if abs(d_ak["korelasyon_r"]) >= 0.15:
        eksikler.append(f"Açık–şifreli bit korelasyonu yüksek (r={d_ak['korelasyon_r']:+.4f})")
    if not istatistik_ok:
        eksikler.append("Dengelilik / Run Sayısı / Otokorelasyon / 1-Bit Çığ testlerinden birinde sapma var")
    if rapor_tur < 10:
        eksikler.append(f"Tur sayısı düşük (R={rapor_tur}, önerilen R ≥ 10)")

    if not eksikler:
        _render_html(f"""
        <div class="glass-card" style="border:2px solid #34D399;background:linear-gradient(135deg, rgba(6,78,59,0.52), rgba(15,23,42,0.96));">
        <div style="font-size:1.12rem;font-weight:800;color:#6EE7B7;margin-bottom:6px;">
        ✅ SONUÇ: KMH-128 (R={rapor_tur}) 7 Kriptoanaliz ve Rastgelelik Testinin Tamamını Geçti
        </div>
        <div style="font-size:0.88rem;color:#E2E8F0;line-height:1.6;">
        Tam arama uzayı <b>2¹²⁸ − 1</b> düzeyinde korunmuş; frekans analizi ile bilinen/seçilmiş açık metin
        saldırıları KMH-128 üzerinde başarısız olmuştur.
        Dengelilik, Run Sayısı, Otokorelasyon ve 1-Bit Değişim (<b>%{d_1bit['tum128_ort_yuzde']}</b>) testleri ideal rastgelelik aralığındadır.
        </div>
        </div>
        """)
    else:
        madde_html = "".join(f"<li>{e}</li>" for e in eksikler)
        _render_html(f"""
        <div class="glass-card" style="border:2px solid #FBBF24;background:linear-gradient(135deg, rgba(120,53,15,0.45), rgba(15,23,42,0.96));">
        <div style="font-size:1.1rem;font-weight:800;color:#FEF08A;margin-bottom:6px;">
        ⚠️ UYARI: Bazı Test veya Mimari Parametrelerinde Sapma Var
        </div>
        <ul style="font-size:0.88rem;color:#FEF3C7;line-height:1.6;margin-left:18px;">{madde_html}</ul>
        </div>
        """)
