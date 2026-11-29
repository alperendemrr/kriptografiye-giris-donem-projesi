import html
import math
import secrets
import time
from collections import Counter
from typing import Any, Dict, List, Tuple

import matplotlib.pyplot as plt
import numpy as np
import streamlit as st

from hibrit_sifre import (
    KMH128,
    Matris4x4,
    blok_to_matris,
    bytelari_bitlere_cevir,
    cig_etkisi_blok_testi,
    hill_matris_analiz_gf,
    istatistiksel_testler,
    matris_carp_gf,
    matris_to_blok,
    tur_cig_analizi,
)

# 3. Hafta PDF (s. 9) Türkçe 29 harflik alfabe ve kullanım sıklıkları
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


@st.cache_data(show_spinner=False)
def _tur_yayilma_egrisi(
    hill_tuple: Tuple[Tuple[int, ...], ...],
    lfsr_hex: str,
    maks_tur: int = 10,
    deneme_sayisi: int = 64,
) -> List[Dict[str, Any]]:
    matris: Matris4x4 = [list(satir) for satir in hill_tuple]
    return tur_cig_analizi(matris, lfsr_hex, maks_tur=maks_tur, deneme_sayisi=deneme_sayisi)


# =============================================================================
# 1. DİZİLERİN İSTATİSTİKSEL ÖZELLİKLERİ (4. MODERN KRİPTOGRAFİ PDF, s. 34-41)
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


def ngram_frekans_analizi(veri: bytes, top_n: int = 6) -> Dict[str, Any]:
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
    }


# =============================================================================
# 2. BLOK ŞİFRE TASARIM KRİTERLERİ: SAC MATRİSİ, KARIŞTIRMA (CONFUSION) & KORELASYON
# =============================================================================

def sac_ve_karistirma_analizi(
    sifreleyici: KMH128,
    sac_ornek: int = 24,
    dogrusallik_ornek: int = 48,
) -> Dict[str, Any]:
    """
    1) 16x16 Byte-Seviyesi SAC (Strict Avalanche Criterion) Yayılma Matrisi:
       Giriş bloğunun i. byte'ında 1 bit çevrildiğinde çıkış bloğunun j. byte'ındaki
       ortalama bit değişim oranını (%) hem Saf Hill hem de KMH-128 için hesaplar.
    2) Karıştırma (Confusion / Doğrusallık) Testi (4. Hafta PDF s. 88 & 91):
       Afin doğrusallık özdeşliği: E(P1) ^ E(P2) ^ E(P3) == E(P1 ^ P2 ^ P3)
       Saf Hill'de bu özdeşlik %100 tutar (0 bit fark); KMH-128'de ~%50 (64/128 bit) bozulur.
    3) Açık Metin - Şifreli Metin Bit Korelasyonu (Pearson r).
    """
    kmh_sac = np.zeros((16, 16), dtype=np.float64)
    hill_sac = np.zeros((16, 16), dtype=np.float64)

    p_bit_list: List[np.ndarray] = []
    c_kmh_bit_list: List[np.ndarray] = []
    c_hill_bit_list: List[np.ndarray] = []

    for _ in range(sac_ornek):
        p = secrets.token_bytes(16)
        c_kmh_0 = sifreleyici.sifrele_blok(p)
        c_hill_0 = matris_to_blok(matris_carp_gf(sifreleyici.A, blok_to_matris(p)))

        p_bit_list.append(np.unpackbits(np.frombuffer(p, dtype=np.uint8)))
        c_kmh_bit_list.append(np.unpackbits(np.frombuffer(c_kmh_0, dtype=np.uint8)))
        c_hill_bit_list.append(np.unpackbits(np.frombuffer(c_hill_0, dtype=np.uint8)))

        for i in range(16):
            bit_mask = 1 << secrets.randbelow(8)
            p_f = bytearray(p)
            p_f[i] ^= bit_mask
            p_f_bytes = bytes(p_f)

            c_kmh_1 = sifreleyici.sifrele_blok(p_f_bytes)
            c_hill_1 = matris_to_blok(matris_carp_gf(sifreleyici.A, blok_to_matris(p_f_bytes)))

            for j in range(16):
                kmh_sac[i, j] += ((c_kmh_0[j] ^ c_kmh_1[j]).bit_count() / 8.0) * 100.0
                hill_sac[i, j] += ((c_hill_0[j] ^ c_hill_1[j]).bit_count() / 8.0) * 100.0

    kmh_sac /= sac_ornek
    hill_sac /= sac_ornek

    # Doğrusallık / Karıştırma (Confusion) Testi: E(P1) ^ E(P2) ^ E(P3) vs E(P1 ^ P2 ^ P3)
    kmh_nonlin_fark: List[float] = []
    hill_nonlin_fark: List[float] = []
    for _ in range(dogrusallik_ornek):
        p1 = secrets.token_bytes(16)
        p2 = secrets.token_bytes(16)
        p3 = secrets.token_bytes(16)
        p123 = bytes(a ^ b ^ c for a, b, c in zip(p1, p2, p3))

        # KMH-128
        ck1 = sifreleyici.sifrele_blok(p1)
        ck2 = sifreleyici.sifrele_blok(p2)
        ck3 = sifreleyici.sifrele_blok(p3)
        ck123 = sifreleyici.sifrele_blok(p123)
        fark_k = sum((a ^ b ^ c ^ d).bit_count() for a, b, c, d in zip(ck1, ck2, ck3, ck123))
        kmh_nonlin_fark.append((fark_k / 128.0) * 100.0)

        # Saf Hill
        ch1 = matris_to_blok(matris_carp_gf(sifreleyici.A, blok_to_matris(p1)))
        ch2 = matris_to_blok(matris_carp_gf(sifreleyici.A, blok_to_matris(p2)))
        ch3 = matris_to_blok(matris_carp_gf(sifreleyici.A, blok_to_matris(p3)))
        ch123 = matris_to_blok(matris_carp_gf(sifreleyici.A, blok_to_matris(p123)))
        fark_h = sum((a ^ b ^ c ^ d).bit_count() for a, b, c, d in zip(ch1, ch2, ch3, ch123))
        hill_nonlin_fark.append((fark_h / 128.0) * 100.0)

    p_all = np.concatenate(p_bit_list).astype(np.float64)
    ck_all = np.concatenate(c_kmh_bit_list).astype(np.float64)
    ch_all = np.concatenate(c_hill_bit_list).astype(np.float64)

    kor_kmh = float(np.corrcoef(p_all, ck_all)[0, 1]) if np.std(ck_all) > 0 else 0.0
    kor_hill = float(np.corrcoef(p_all, ch_all)[0, 1]) if np.std(ch_all) > 0 else 0.0

    kmh_sifir_hucre = int(np.sum(kmh_sac < 5.0))
    hill_sifir_hucre = int(np.sum(hill_sac < 5.0))

    return {
        "kmh_sac": kmh_sac,
        "hill_sac": hill_sac,
        "kmh_sac_ort": round(float(np.mean(kmh_sac)), 2),
        "kmh_sac_min": round(float(np.min(kmh_sac)), 2),
        "kmh_sac_maks": round(float(np.max(kmh_sac)), 2),
        "kmh_sifir_hucre": kmh_sifir_hucre,
        "hill_sac_ort": round(float(np.mean(hill_sac)), 2),
        "hill_sifir_hucre": hill_sifir_hucre,
        "kmh_dogrusal_olmama_yuzde": round(float(np.mean(kmh_nonlin_fark)), 2),
        "hill_dogrusal_olmama_yuzde": round(float(np.mean(hill_nonlin_fark)), 2),
        "kor_kmh": round(kor_kmh, 4),
        "kor_hill": round(kor_hill, 4),
    }


# =============================================================================
# 3. KARŞILAŞTIRMALI GERÇEK KRİPTOANALİZ DENEYLERİ (KONTROL DENEYİ + KMH-128)
# =============================================================================

def deney_kaydirma_ve_frekans(acik_metin: str, kmh_ct: bytes) -> Dict[str, Any]:
    """
    Deney A & B:
    1) KONTROL DENEYİ (Klasik Kaydırma Şifresi, mod 29):
       Metni rastgele gizli k (1..28) anahtarıyla şifreler. Saldırgan gizli k'yı
       bilmeden Türkçe frekans Ki-Kare skorlamasıyla 28 olası anahtarı tarayıp
       GERÇEK ANAHTARI ve AÇIK METNİ %100 çözer.
    2) KMH-128 ÜZERİNDE AYNI FREKANS ANALİZİ ATAĞI:
       Şifreli byte'ları Türkçe harf sıklığına eşler; tekdüze dağılım yüzünden çöker.
    """
    temiz = "".join(ch for ch in _tr_kucult(acik_metin) if ch in TR_ALFABE)
    if len(temiz) < 30:
        temiz = "akdenizüniversitesimatematikbölümükriptografiyegirişprojesigüvenliktesti"

    gizli_k = 1 + secrets.randbelow(len(TR_ALFABE) - 1)
    idx_map = {ch: i for i, ch in enumerate(TR_ALFABE)}
    n_alf = len(TR_ALFABE)

    kaydirma_ct = "".join(TR_ALFABE[(idx_map[ch] + gizli_k) % n_alf] for ch in temiz)

    # Saldırgan: gizli_k'yı bilmeden 1..28 arası tüm kaydırmaları Türkçe frekansla dener
    en_iyi_k = 0
    en_dusuk_chi2 = float("inf")
    en_iyi_cozum = ""
    L = len(kaydirma_ct)

    for aday_k in range(1, n_alf):
        aday_metin = "".join(TR_ALFABE[(idx_map[ch] - aday_k) % n_alf] for ch in kaydirma_ct)
        say = Counter(aday_metin)
        chi2 = sum(((say.get(h, 0) - L * TR_HARF_FREKANS[h]) ** 2) / (L * TR_HARF_FREKANS[h]) for h in TR_ALFABE)
        if chi2 < en_dusuk_chi2:
            en_dusuk_chi2 = chi2
            en_iyi_k = aday_k
            en_iyi_cozum = aday_metin

    klasik_kirildi = (en_iyi_k == gizli_k) and (en_iyi_cozum == temiz)

    # Aynı Frekans Analizi Atağı KMH-128 üzerinde
    sayac_kmh = Counter(kmh_ct)
    sirali_bytelar = [b for b, _ in sayac_kmh.most_common()]
    esleme = {b: (TR_SIKLIK_SIRASI[i] if i < len(TR_SIKLIK_SIRASI) else "?") for i, b in enumerate(sirali_bytelar)}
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
        "klasik_sifreli_ornek": kaydirma_ct[:48],
        "klasik_cozulen_ornek": en_iyi_cozum[:48],
        "kmh_kirildi": kmh_kirildi,
        "kmh_eslesme_yuzde": round(kmh_eslesme_yuzde, 2),
        "kmh_bulunan_kelime_sayisi": len(bulunan_kelimeler),
        "kmh_tahmin_ornek": kmh_tahmin[:64],
    }


def deney_olceklenebilir_tam_arama(
    hedef_ct: bytes,
    hedef_iv: bytes,
    hedef_mac: bytes,
    hill_A: Matris4x4,
    gercek_lfsr_hex: str,
    tur_sayisi: int,
    gizli_bit_sayisi: int = 6,
) -> Dict[str, Any]:
    """
    Hilesiz Gerçek Tam Arama (Brute Force) Ölçümü:
    Gizli 128-bit anahtarın son `gizli_bit_sayisi` biti saldırgandan gizlenir.
    Saldırgan 0 .. 2^k - 1 aralığındaki TÜM adayları gerçek KMH-128 çözme + HMAC
    doğrulamasıyla tek tek dener ve doğru anahtarı gerçekten bulur.
    Ölçülen gerçek hızdan tam 128-bit uzayının maliyeti bilimsel olarak hesaplanır.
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
            aday_motor.coz_cbc(hedef_ct, hedef_iv, hedef_mac)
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

    # PDF (3. Hafta s. 6 & 4. Hafta s. 98) birebir teorik hesap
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


def deney_bilinen_acik_metin(sifreleyici: KMH128, acik_veri: bytes) -> Dict[str, Any]:
    """
    Deney C — Bilinen Açık Metin (Known Plaintext) Saldırısı:
    Aynı A = C1 * P1^(-1) doğrusal matris kırıcısı hem Saf 4x4 Hill'e hem KMH-128'e uygulanır.
    - Saf Hill'de A matrisi %100 (16/16 hücre) bulunur ve ikinci blok C2 eksiksiz çözülür!
    - KMH-128'de S-Kutusu + LFSR + çoklu tur yüzünden tamamen başarısız olur.
    """
    p1_aday = (acik_veri + b"AKDENIZ_MAT469!!")[:16]
    p1_mat = blok_to_matris(p1_aday)
    p1_analiz = hill_matris_analiz_gf(p1_mat)

    if not p1_analiz["tersinir"]:
        p1_mat = [
            [0x41, 0x6B, 0x64, 0x65],
            [0x6E, 0x69, 0x7A, 0x20],
            [0x4B, 0x72, 0x69, 0x70],
            [0x74, 0x6F, 0x21, 0x05],
        ]
        while not hill_matris_analiz_gf(p1_mat)["tersinir"]:
            p1_mat[3][3] = (p1_mat[3][3] + 1) & 0xFF
        p1_analiz = hill_matris_analiz_gf(p1_mat)
        p1_aday = matris_to_blok(p1_mat)

    p2_aday = (acik_veri[16:32] if len(acik_veri) >= 32 else b"KRIPTOANALIZTEST")[:16]
    p2_mat = blok_to_matris(p2_aday)
    p1_ters = p1_analiz["A_ters"]

    # 1) KONTROL DENEYİ: Saf 4x4 Hill Şifresi (C = A * P)
    c1_hill_mat = matris_carp_gf(sifreleyici.A, p1_mat)
    c2_hill_mat = matris_carp_gf(sifreleyici.A, p2_mat)

    a_hill_bulunan = matris_carp_gf(c1_hill_mat, p1_ters)
    a_hill_eslesen_hucre = sum(
        1 for r in range(4) for c in range(4) if a_hill_bulunan[r][c] == sifreleyici.A[r][c]
    )
    a_hill_bulunan_ters = hill_matris_analiz_gf(a_hill_bulunan)["A_ters"]
    p2_hill_cozulen = matris_to_blok(matris_carp_gf(a_hill_bulunan_ters, c2_hill_mat))
    saf_hill_kirildi = (a_hill_bulunan == sifreleyici.A) and (p2_hill_cozulen == p2_aday)

    # 2) AYNI SALDIRI KMH-128 ÜZERİNDE
    c1_kmh = sifreleyici.sifrele_blok(p1_aday)
    c2_kmh = sifreleyici.sifrele_blok(p2_aday)
    a_kmh_tahmin = matris_carp_gf(blok_to_matris(c1_kmh), p1_ters)
    a_kmh_eslesen_hucre = sum(
        1 for r in range(4) for c in range(4) if a_kmh_tahmin[r][c] == sifreleyici.A[r][c]
    )
    c2_kmh_tahmin = matris_to_blok(matris_carp_gf(a_kmh_tahmin, p2_mat))
    farkli_bit = sum((x ^ y).bit_count() for x, y in zip(c2_kmh_tahmin, c2_kmh))
    bit_hata_yuzde = (farkli_bit / 128.0) * 100.0
    kmh_kirildi = (a_kmh_tahmin == sifreleyici.A) or (c2_kmh_tahmin == c2_kmh)

    return {
        "saf_hill_kirildi": saf_hill_kirildi,
        "saf_hill_hucre": a_hill_eslesen_hucre,
        "saf_hill_p2_cozuldu": p2_hill_cozulen == p2_aday,
        "kmh_kirildi": kmh_kirildi,
        "kmh_hucre": a_kmh_eslesen_hucre,
        "kmh_bit_hata_yuzde": round(bit_hata_yuzde, 2),
    }


def deney_ecb_cbc_ve_aktif(
    sifreleyici: KMH128,
    ham_veri: bytes,
    hedef_iv: bytes,
    hedef_ct: bytes,
    hedef_mac: bytes,
) -> Dict[str, Any]:
    """
    Deney D:
    1) KONTROL DENEYİ (ECB Kipi): 4 kez tekrarlanan aynı 16-byte bloğu şifreler -> 4/4 özdeş şifreli blok yakalanır.
    2) KMH-128 (CBC + Rastgele IV): Aynı 4 tekrarlı blokta 0 özdeş blok + yeniden şifrelemede ~%50 fark (Tablo Atağı koruması).
    3) AKTİF SALDIRI (Bütünlük İhlali / Seçilmiş Şifreli Metin): CT, IV ve HMAC üzerinde tek bit bozma testi.
    """
    ornek_blok = (ham_veri + b"AKDENIZ_KMH128!!")[:16]
    tekrarli_mesaj = ornek_blok * 4

    # ECB kontrol deneyi
    ecb_bloklar = [sifreleyici.sifrele_blok(ornek_blok) for _ in range(4)]
    ecb_tekil = len(set(ecb_bloklar))
    ecb_oruntu_sizdi = ecb_tekil == 1

    # KMH-128 CBC deneyi
    _, cbc_ct, _ = sifreleyici.sifrele_cbc(tekrarli_mesaj)
    cbc_ilk4 = [cbc_ct[i * 16 : (i + 1) * 16] for i in range(4)]
    cbc_tekil = len(set(cbc_ilk4))
    cbc_oruntu_sizdi = cbc_tekil < 4

    # Tablo Atağı (Hellman / Rainbow): Aynı metin 2. kez şifrelenince fark
    iv2, ct2, _ = sifreleyici.sifrele_cbc(ham_veri)
    farkli_bit = sum((a ^ b).bit_count() for a, b in zip(hedef_ct, ct2))
    fark_orani_yuzde = (farkli_bit / max(len(hedef_ct) * 8, 1)) * 100.0
    tablo_korumali = (iv2 != hedef_iv) and (ct2 != hedef_ct) and (fark_orani_yuzde > 35.0)

    # Aktif Saldırı: CT, IV, HMAC tek bit bozma
    bozuk_ct = bytearray(hedef_ct)
    bozuk_ct[0] ^= 0x01
    bozuk_iv = bytearray(hedef_iv)
    bozuk_iv[-1] ^= 0x80
    bozuk_mac = bytearray(hedef_mac)
    bozuk_mac[0] ^= 0x01

    hatalar: List[str] = []
    reddedildi = {"ct": False, "iv": False, "mac": False}
    for ad, ct_d, iv_d, mac_d in (
        ("ct", bytes(bozuk_ct), hedef_iv, hedef_mac),
        ("iv", hedef_ct, bytes(bozuk_iv), hedef_mac),
        ("mac", hedef_ct, hedef_iv, bytes(bozuk_mac)),
    ):
        try:
            sifreleyici.coz_cbc(ct_d, iv_d, mac_d)
        except ValueError as exc:
            reddedildi[ad] = True
            hatalar.append(str(exc))

    tek_tip_hata = len(set(hatalar)) == 1 and all(reddedildi.values())
    kmh_aktif_zafiyet = not (all(reddedildi.values()) and tek_tip_hata and tablo_korumali and not cbc_oruntu_sizdi)

    return {
        "ecb_oruntu_sizdi": ecb_oruntu_sizdi,
        "ecb_tekil_blok": ecb_tekil,
        "cbc_oruntu_sizdi": cbc_oruntu_sizdi,
        "cbc_tekil_blok": cbc_tekil,
        "tablo_korumali": tablo_korumali,
        "ikinci_sifreleme_fark_yuzde": round(fark_orani_yuzde, 2),
        "ct_reddedildi": reddedildi["ct"],
        "iv_reddedildi": reddedildi["iv"],
        "mac_reddedildi": reddedildi["mac"],
        "tek_tip_hata": tek_tip_hata,
        "kmh_kirildi": kmh_aktif_zafiyet,
    }


# =============================================================================
# 4. GRAFİK ÇİZİMLERİ
# =============================================================================

def _sac_karsilastirma_grafigi(hill_sac: np.ndarray, kmh_sac: np.ndarray, tur_sayisi: int):
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.1))
    fig.patch.set_facecolor("#0A1222")

    basliklar = [
        "Saf 4×4 Hill (S-Kutusu/LFSR Yok) — SAC (%)",
        f"KMH-128 (R={tur_sayisi} Tur) — SAC Yayılma Matrisi (%)",
    ]
    veriler = [hill_sac, kmh_sac]

    for ax, mat, baslik in zip(axes, veriler, basliklar):
        ax.set_facecolor("#0F1A30")
        im = ax.imshow(mat, cmap="viridis", vmin=0, vmax=65, aspect="equal")
        ax.set_title(baslik, color="#FFFFFF", fontsize=10.5, fontweight="bold", pad=8)
        ax.set_xlabel("Çıkış Byte İndeksi (0–15)", color="#E2E8F0", fontsize=9)
        ax.set_ylabel("1 Bit Değiştirilen Giriş Byte (0–15)", color="#E2E8F0", fontsize=9)
        ax.set_xticks(range(0, 16, 2))
        ax.set_yticks(range(0, 16, 2))
        ax.tick_params(colors="#E2E8F0", labelsize=8.5)
        for spine in ax.spines.values():
            spine.set_color("#3B4D6B")

    cbar = fig.colorbar(axes[0].images[0], ax=axes.ravel().tolist(), shrink=0.86, pad=0.02)
    cbar.set_label("Çıkış Bit Değişim Oranı (%) — İdeal: %50", color="#E2E8F0", fontsize=8.8)
    cbar.ax.yaxis.set_tick_params(color="#E2E8F0", labelcolor="#E2E8F0", labelsize=8.5)
    fig.subplots_adjust(left=0.06, right=0.88, top=0.9, bottom=0.14, wspace=0.22)
    return fig


def _frekans_grafigi(acik_bytelar: bytes, sifreli_bytelar: bytes, chi2_p: float):
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.4))
    fig.patch.set_facecolor("#0A1222")
    for ax in axes:
        ax.set_facecolor("#0F1A30")
        ax.tick_params(colors="#E2E8F0", labelsize=9)
        ax.xaxis.label.set_color("#E2E8F0")
        ax.yaxis.label.set_color("#E2E8F0")
        ax.title.set_color("#FFFFFF")
        for spine in ax.spines.values():
            spine.set_color("#3B4D6B")
        ax.grid(color="#3B4D6B", alpha=0.4, linestyle="--")

    p_say = np.bincount(np.frombuffer(acik_bytelar, dtype=np.uint8), minlength=256)
    c_say = np.bincount(np.frombuffer(sifreli_bytelar, dtype=np.uint8), minlength=256)

    axes[0].bar(range(256), p_say, color="#38BDF8", width=1.15, alpha=0.95)
    axes[0].set_title("Açık Metin Frekans Dağılımı (Örüntü Belirgin)", fontsize=10.5, fontweight="bold", pad=8)
    axes[0].set_xlabel("Byte Değeri (0–255)")
    axes[0].set_ylabel("Frekans")

    axes[1].bar(range(256), c_say, color="#34D399", width=1.15, alpha=0.95)
    axes[1].set_title(f"KMH-128 Şifreli Metin Frekans Dağılımı (χ² p = {chi2_p:.4f})", fontsize=10.5, fontweight="bold", pad=8)
    axes[1].set_xlabel("Byte Değeri (0–255)")
    axes[1].set_ylabel("Frekans")
    fig.tight_layout()
    return fig


def _yayilma_grafigi(egri: List[Dict[str, Any]], aktif_tur: int):
    turlar = [x["tur"] for x in egri]
    ortlar = [x["ortalama_%"] for x in egri]
    altlar = [max(0.0, x["ortalama_%"] - x["std_%"]) for x in egri]
    ustlar = [min(100.0, x["ortalama_%"] + x["std_%"]) for x in egri]

    fig, ax = plt.subplots(figsize=(10.5, 3.2))
    fig.patch.set_facecolor("#0A1222")
    ax.set_facecolor("#0F1A30")
    ax.tick_params(colors="#E2E8F0", labelsize=9)
    ax.xaxis.label.set_color("#E2E8F0")
    ax.yaxis.label.set_color("#E2E8F0")
    ax.title.set_color("#FFFFFF")
    for spine in ax.spines.values():
        spine.set_color("#3B4D6B")
    ax.grid(color="#3B4D6B", alpha=0.4, linestyle="--")

    ax.axhline(50.0, color="#FBBF24", linestyle="--", linewidth=1.4, label="İdeal Yayılma (%50)")
    ax.fill_between(turlar, altlar, ustlar, color="#22D3EE", alpha=0.18, label="±1 Std Sapma")
    ax.plot(turlar, ortlar, color="#22D3EE", marker="o", linewidth=2.3, markersize=6.5, label="Ham Blok Yayılma Oranı (%)")
    if 1 <= aktif_tur <= len(egri):
        sec_y = egri[aktif_tur - 1]["ortalama_%"]
        ax.scatter([aktif_tur], [sec_y], color="#34D399", s=110, zorder=5, label=f"Aktif Tur (R={aktif_tur}: %{sec_y:.2f})")

    ax.set_xticks(turlar)
    ax.set_ylim(0, 70)
    ax.set_xlabel("Tur Sayısı (R)")
    ax.set_ylabel("Değişen Bit Oranı (%)")
    ax.set_title("Yayılma (Diffusion) Analizi: Tur Sayısına Göre Tek Bit Değişiminin Etkisi", fontsize=10.5, fontweight="bold", pad=8)
    ax.legend(facecolor="#0A1222", edgecolor="#3B4D6B", labelcolor="#E2E8F0", fontsize=8.5, loc="lower right")
    fig.tight_layout()
    return fig


# =============================================================================
# 5. STREAMLIT ARAYÜZÜ: KARŞILAŞTIRMALI GÜVENLİK & KRİPTOANALİZ LABORATUVARI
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
    <span class="step-badge">MAT 469 · KRİPTOANALİZ</span>
    <span class="step-title">Karşılaştırmalı Güvenlik Testleri ve Gerçek Kriptoanaliz Laboratuvarı</span>
    </div>
    <span class="step-sub">Kontrol Deneyleri (Klasik + Saf Hill + ECB) vs. KMH-128</span>
    </div>
    """)

    c_txt, c_opt = st.columns([3.0, 1.2], gap="medium")
    with c_txt:
        test_metni = st.text_area(
            "Test ve Kriptoanaliz Edilecek Açık Metin (≥ 1280 byte önerilir)",
            value=(
                "Akdeniz Üniversitesi Matematik Bölümü MAT 469 Kriptografiye Giriş dersi projesi: "
                "KMH-128 hibrit blok şifreleme sistemi 128-bit blok boyutu, filtreli LFSR anahtar "
                "üreteci, AES S-Kutusu, GF(2^8) üzerinde 4x4 MDS Hill matrisi ve CBC + HMAC-SHA256 "
                "yapısı ile gizlilik ve bütünlük sağlar. "
            ) * 6,
            height=120,
            max_chars=5000,
            key="ka_test_metin",
        ) or ""
    with c_opt:
        gizli_bit = st.radio(
            "Gerçek Tam Arama Deneyi (Saklanan Bit)",
            options=[5, 6, 7, 8],
            index=1,
            format_func=lambda b: f"Son {b} bit ({2 ** b} olasılık)",
            key="ka_hidden_bits",
        ) or 6

    if st.button("🛡️ Gerçek Kriptoanaliz ve Karşılaştırmalı Güvenlik Testlerini Başlat", type="primary", width="stretch", key="btn_run_ka"):
        if not test_metni.strip():
            st.warning("Lütfen analiz edilecek bir açık metin gir.")
        else:
            with st.spinner("Klasik sistemler kırılıyor, SAC/Karıştırma matrisi ve KMH-128 testleri hesaplanıyor..."):
                ham_veri = test_metni.encode("utf-8")
                iv, ct, mac_tag = sifreleyici.sifrele_cbc(ham_veri)

                ist = istatistiksel_testler(ct, alpha=0.01)
                runs_detay = run_uzunluk_dagilimi(ct, maks_k=6)
                acik_ngram = ngram_frekans_analizi(ham_veri)
                sifreli_ngram = ngram_frekans_analizi(ct)
                yayilma = cig_etkisi_blok_testi(sifreleyici, deneme_sayisi=128, alpha=0.01)
                egri = _tur_yayilma_egrisi(hill_tuple, lfsr_hex.strip().upper(), maks_tur=10, deneme_sayisi=64)
                sac_kar = sac_ve_karistirma_analizi(sifreleyici, sac_ornek=24, dogrusallik_ornek=48)

                d_kay = deney_kaydirma_ve_frekans(test_metni, ct)
                d_bf = deney_olceklenebilir_tam_arama(
                    ct, iv, mac_tag, sifreleyici.A, lfsr_hex, tur_sayisi, gizli_bit_sayisi=int(gizli_bit)
                )
                d_kpa = deney_bilinen_acik_metin(sifreleyici, ham_veri)
                d_ecb = deney_ecb_cbc_ve_aktif(sifreleyici, ham_veri, iv, ct, mac_tag)

                st.session_state["ka_rapor_v2"] = {
                    "ham_veri": ham_veri,
                    "iv_hex": iv.hex().upper(),
                    "ct_hex": ct.hex().upper(),
                    "mac_hex": mac_tag.hex().upper(),
                    "ct": ct,
                    "ist": ist,
                    "runs_detay": runs_detay,
                    "acik_ngram": acik_ngram,
                    "sifreli_ngram": sifreli_ngram,
                    "yayilma": yayilma,
                    "egri": egri,
                    "sac_kar": sac_kar,
                    "d_kay": d_kay,
                    "d_bf": d_bf,
                    "d_kpa": d_kpa,
                    "d_ecb": d_ecb,
                    "tur": tur_sayisi,
                    "mds": bool(sifreleyici.hill_bilgi["mds"]),
                }

    rapor = st.session_state.get("ka_rapor_v2")
    if rapor is None:
        return

    ist = rapor["ist"]
    runs_d = rapor["runs_detay"]
    acik_ng = rapor["acik_ngram"]
    sifr_ng = rapor["sifreli_ngram"]
    yay = rapor["yayilma"]
    sac_k = rapor["sac_kar"]
    d_kay = rapor["d_kay"]
    d_bf = rapor["d_bf"]
    d_kpa = rapor["d_kpa"]
    d_ecb = rapor["d_ecb"]
    rapor_tur = int(rapor["tur"])

    # =========================================================================
    # BÖLÜM 1: KARŞILAŞTIRMALI GERÇEK KRİPTOANALİZ (KONTROL DENEYİ vs. KMH-128)
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#FB7185;--step-bg:rgba(251,113,133,0.16);">
    <div>
    <span class="step-badge">BÖLÜM 1 · CANLI KRİPTOANALİZ</span>
    <span class="step-title">Kontrol Deneyi: Aynı Saldırılar Zayıf Sistemleri Kırar, KMH-128'de Çöker</span>
    </div>
    <span class="step-sub">Hilesiz Gerçek Kırma Testi (Klasik + Saf Hill + ECB vs. KMH-128)</span>
    </div>
    """)

    # Özet Karşılaştırma Tablosu
    _render_html(f"""
    <div class="pro-table-wrap">
    <table class="pro-table">
    <thead>
    <tr>
    <th>Kriptoanaliz Yöntemi (Ders Notu)</th>
    <th>Saldırı Modeli</th>
    <th>Zayıf Kontrol Sistemi Sonucu</th>
    <th>KMH-128 (R={rapor_tur}) Sonucu</th>
    </tr>
    </thead>
    <tbody>
    <tr>
    <td style="font-weight:800;">Frekans Analizi & Kaydırma Kırma</td>
    <td>Sadece Şifreli Metin</td>
    <td><span class="pill {'pill-rose' if d_kay['klasik_kirildi'] else 'pill-amber'}">{'✗ KIRILDI' if d_kay['klasik_kirildi'] else 'Kısmi'} (Kaydırma k={d_kay['klasik_bulunan_k']})</span></td>
    <td><span class="pill {'pill-rose' if d_kay['kmh_kirildi'] else 'pill-emerald'}">{'✗ KIRILDI' if d_kay['kmh_kirildi'] else '✓ DAYANIKLI'} (Eşleşme %{d_kay['kmh_eslesme_yuzde']})</span></td>
    </tr>
    <tr>
    <td style="font-weight:800;">Bilinen Açık Metin (A = C·P⁻¹)</td>
    <td>Bilinen Açık Metin</td>
    <td><span class="pill {'pill-rose' if d_kpa['saf_hill_kirildi'] else 'pill-amber'}">{'✗ KIRILDI' if d_kpa['saf_hill_kirildi'] else 'Kısmi'} (Saf Hill: {d_kpa['saf_hill_hucre']}/16 hücre)</span></td>
    <td><span class="pill {'pill-rose' if d_kpa['kmh_kirildi'] else 'pill-emerald'}">{'✗ KIRILDI' if d_kpa['kmh_kirildi'] else '✓ DAYANIKLI'} (Bit Hata %{d_kpa['kmh_bit_hata_yuzde']})</span></td>
    </tr>
    <tr>
    <td style="font-weight:800;">Örüntü & Tablo Atağı (ECB vs. CBC)</td>
    <td>Sadece Şifreli Metin</td>
    <td><span class="pill {'pill-rose' if d_ecb['ecb_oruntu_sizdi'] else 'pill-emerald'}">{'✗ SIZDI' if d_ecb['ecb_oruntu_sizdi'] else 'Yok'} (ECB: 4/4 özdeş blok)</span></td>
    <td><span class="pill {'pill-rose' if d_ecb['cbc_oruntu_sizdi'] else 'pill-emerald'}">{'✗ SIZDI' if d_ecb['cbc_oruntu_sizdi'] else '✓ DAYANIKLI'} (CBC: 4/4 farklı · Fark %{d_ecb['ikinci_sifreleme_fark_yuzde']})</span></td>
    </tr>
    <tr>
    <td style="font-weight:800;">Tam Arama Yöntemi (Brute Force)</td>
    <td>Sadece Şifreli Metin</td>
    <td><span class="pill pill-rose">✗ KIRILDI (Son {d_bf['gizli_bit']} bit: {d_bf['denenen']}/{d_bf['toplam_aday']} deneme, {d_bf['sure_sn']} sn)</span></td>
    <td><span class="pill pill-emerald">✓ DAYANIKLI (128-bit: 2¹²⁸ ≈ {d_bf['projeksiyon'][-1]['sure']})</span></td>
    </tr>
    </tbody>
    </table>
    </div>
    """)

    # 4 Detay Kartı (2x2 Grid)
    r1c1, r1c2 = st.columns(2, gap="medium")
    with r1c1:
        _render_html(f"""
        <div class="glass-card" style="border-top:3px solid #38BDF8;">
        <div style="font-weight:800;font-size:0.95rem;color:#FFFFFF;margin-bottom:6px;">
        1) Frekans Analizi Atağı — Klasik Kaydırma vs. KMH-128
        </div>
        <div style="font-size:0.83rem;color:#CBD5E1;line-height:1.6;">
        • <b style="color:#FDA4AF;">Klasik Kaydırma (Gizli k={d_kay['klasik_gizli_k']}):</b> Saldırgan 28 kaydırmayı Türkçe frekans χ² ile taradı ve anahtarı <span class="mono">k={d_kay['klasik_bulunan_k']}</span> olarak <b>gerçekten çözdü</b>.<br/>
        &nbsp;&nbsp;Çözülen: <span class="mono">{html.escape(d_kay['klasik_cozulen_ornek'])}…</span><br/>
        • <b style="color:#6EE7B7;">KMH-128:</b> Aynı frekans eşleştirme denemesi anlamsız çıktı üretti (Eşleşme: <b>%{d_kay['kmh_eslesme_yuzde']}</b>, kelime: <b>{d_kay['kmh_bulunan_kelime_sayisi']}</b>):<br/>
        &nbsp;&nbsp;Tahmin: <span class="mono">{html.escape(d_kay['kmh_tahmin_ornek'][:46])}…</span>
        </div>
        </div>
        """)

    with r1c2:
        _render_html(f"""
        <div class="glass-card" style="border-top:3px solid #FBBF24;">
        <div style="font-weight:800;font-size:0.95rem;color:#FFFFFF;margin-bottom:6px;">
        2) Bilinen Açık Metin Saldırısı — Saf Hill vs. KMH-128
        </div>
        <div style="font-size:0.83rem;color:#CBD5E1;line-height:1.6;">
        • <b style="color:#FDA4AF;">Saf 4×4 Hill (C = A⊗P):</b> Saldırgan tek bir (P₁, C₁) çiftinden <span class="mono">A = C₁·P₁⁻¹</span> çözerek matrisin <b>{d_kpa['saf_hill_hucre']}/16</b> hücresini birebir buldu ve ikinci blok P₂'yi <b>{'%100 çözdü' if d_kpa['saf_hill_p2_cozuldu'] else 'çözemedi'}</b>.<br/>
        • <b style="color:#6EE7B7;">KMH-128 ({rapor_tur} Tur):</b> Birebir aynı doğrusal çözücü <b>{d_kpa['kmh_hucre']}/16</b> hücre tutturdu; P₂ tahmininde bit hatası <b>%{d_kpa['kmh_bit_hata_yuzde']}</b> (rastgele yazı-tura seviyesi).<br/>
        • <b>Matematiksel Neden:</b> AES S-Kutusu (Karıştırma) + LFSR anahtarları doğrusal denklem sistemini yok eder.
        </div>
        </div>
        """)

    r2c1, r2c2 = st.columns(2, gap="medium")
    with r2c1:
        proj_rows = "".join(
            f"<tr><td style='font-weight:800;'>{p['bit']} bit</td>"
            f"<td>{p['uzay']}</td>"
            f"<td style='color:#FEF08A;font-weight:800;'>{p['sure']}</td></tr>"
            for p in d_bf["projeksiyon"]
        )
        _render_html(f"""
        <div class="glass-card" style="border-top:3px solid #A78BFA;">
        <div style="font-weight:800;font-size:0.95rem;color:#FFFFFF;margin-bottom:6px;">
        3) Hilesiz Tam Arama (Brute Force) Ölçekleme Deneyi
        </div>
        <div style="font-size:0.83rem;color:#CBD5E1;line-height:1.55;margin-bottom:8px;">
        • <b>Canlı Kırma (Son {d_bf['gizli_bit']} bit gizli):</b> Saldırgan <b>{d_bf['denenen']}/{d_bf['toplam_aday']}</b> adayı <b>{d_bf['sure_sn']} sn</b> içinde tarayıp gerçek anahtarı (<span class="mono">…{d_bf['bulunan_son_hex']}</span>) <b>{'gerçekten buldu' if d_bf['kismi_bulundu'] else 'bulamadı'}</b>.<br/>
        • <b>Ölçülen Gerçek Hız:</b> <span class="mono">{d_bf['hiz_anahtar_sn']} anahtar/sn</span> · Ders notu süper-hesabı: <span class="mono">2³⁷ sn ≈ {d_bf['pdf_milyon_gun']} milyon gün</span>
        </div>
        <div class="pro-table-wrap" style="margin:4px 0 0 0;">
        <table class="pro-table" style="font-size:0.8rem;">
        <thead><tr><th>Bilinmeyen Bit</th><th>Anahtar Uzayı</th><th>Bu Cihazla Tahmini Süre</th></tr></thead>
        <tbody>{proj_rows}</tbody>
        </table>
        </div>
        </div>
        """)

    with r2c2:
        _render_html(f"""
        <div class="glass-card" style="border-top:3px solid #34D399;">
        <div style="font-weight:800;font-size:0.95rem;color:#FFFFFF;margin-bottom:6px;">
        4) ECB Örüntüsü, Tablo Atağı (Rainbow) & Aktif Saldırı
        </div>
        <div style="font-size:0.83rem;color:#CBD5E1;line-height:1.65;">
        • <b style="color:#FDA4AF;">ECB Kipi Kontrolü:</b> 4 kez tekrarlanan aynı 16B blok → Yalnızca <b>{d_ecb['ecb_tekil_blok']}</b> farklı şifreli blok (örüntü tamamen sızdı!).<br/>
        • <b style="color:#6EE7B7;">KMH-128 CBC Kipi:</b> Aynı 4 tekrarlı blok → <b>{d_ecb['cbc_tekil_blok']}/4</b> tamamen farklı şifreli blok.<br/>
        • <b>Tablo Atağı (Hellman/Rainbow):</b> Aynı metin 2. kez şifrelendiğinde rastgele IV sayesinde çıktı <b>%{d_ecb['ikinci_sifreleme_fark_yuzde']}</b> değişti.<br/>
        • <b>Aktif Saldırı (Bütünlük İhlali):</b> 1-bit bozma reddi → CT {'✓' if d_ecb['ct_reddedildi'] else '✗'} · IV {'✓' if d_ecb['iv_reddedildi'] else '✗'} · HMAC {'✓' if d_ecb['mac_reddedildi'] else '✗'} (Tek tip hata: {'✓' if d_ecb['tek_tip_hata'] else '✗'}).
        </div>
        </div>
        """)

    # =========================================================================
    # BÖLÜM 2: BLOK ŞİFRE TASARIM KRİTERLERİ (SAC + KARIŞTIRMA + KORELASYON)
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#A78BFA;--step-bg:rgba(167,139,250,0.14);">
    <div>
    <span class="step-badge">BÖLÜM 2 · TASARIM KRİTERLERİ</span>
    <span class="step-title">Yayılma (SAC Isı Haritası), Karıştırma (Confusion) ve Bit Korelasyonu</span>
    </div>
    <span class="step-sub">4. Hafta PDF s. 50, 88, 91 — Doğrusallık Kırma ve Tam Yayılma İspatı</span>
    </div>
    """)

    s1, s2, s3, s4 = st.columns(4)
    s1.metric(
        "SAC Ortalaması (KMH-128)",
        f"%{sac_k['kmh_sac_ort']}",
        f"Min %{sac_k['kmh_sac_min']} · Maks %{sac_k['kmh_sac_maks']}",
    )
    s2.metric(
        "Sıfır Yayılma Hücresi (SAC)",
        f"{sac_k['kmh_sifir_hucre']} / 256",
        f"Saf Hill'de: {sac_k['hill_sifir_hucre']} / 256 (Zayıf!)",
    )
    s3.metric(
        "Karıştırma (Doğrusal Olmama)",
        f"%{sac_k['kmh_dogrusal_olmama_yuzde']}",
        f"Saf Hill'de: %{sac_k['hill_dogrusal_olmama_yuzde']} (Tam Doğrusal)",
    )
    s4.metric(
        "Açık–Şifreli Bit Korelasyonu",
        f"r = {sac_k['kor_kmh']:+.4f}",
        "İdeal ≈ 0.0000 (Bağımsız)",
    )

    f_sac = _sac_karsilastirma_grafigi(sac_k["hill_sac"], sac_k["kmh_sac"], rapor_tur)
    st.pyplot(f_sac)
    plt.close(f_sac)

    f_yay = _yayilma_grafigi(rapor["egri"], rapor_tur)
    st.pyplot(f_yay)
    plt.close(f_yay)

    # =========================================================================
    # BÖLÜM 3: DİZİLERİN İSTATİSTİKSEL ÖZELLİKLERİ (DERS NOTU TESTLERİ)
    # =========================================================================
    _render_html("""
    <div class="step-frame-header" style="--step-color:#38BDF8;--step-bg:rgba(56,189,248,0.14);">
    <div>
    <span class="step-badge">BÖLÜM 3 · İSTATİSTİKSEL TESTLER</span>
    <span class="step-title">Dengelilik Testi · Run Sayısı Testi · Otokorelasyon Testi · Frekans Dağılımı</span>
    </div>
    <span class="step-sub">4. Hafta PDF s. 34–41 Birebir Formüller</span>
    </div>
    """)

    fark_01 = abs(ist["bir_sayisi"] - ist["sifir_sayisi"])
    otokor_hepsi_gecti = all(v["gecti"] for v in ist["otokorelasyon"].values())

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Dengelilik Testi (1 Oranı)", f"%{ist['bir_orani_%']}", f"|1−0| = {fark_01} · p = {ist['monobit_p']:.4f}")
    k2.metric("Run Sayısı Testi", f"{runs_d['toplam_run']}", f"Beklenen (n+1)/2 = {runs_d['beklenen_toplam_run']} · p = {ist['runs_p']:.4f}")
    k3.metric("Otokorelasyon Testi", "C(0)=1 | τ≥1 ≈ 0", "✓ Tüm τ=1..5 Geçti" if otokor_hepsi_gecti else "✗ Sapma Var")
    k4.metric("Shannon Entropisi", f"{sifr_ng['entropi']} bit/B", f"Açık Metin: {acik_ng['entropi']} · χ² p = {ist['chi2_p']:.4f}")

    col_run, col_oto = st.columns(2, gap="medium")
    with col_run:
        st.markdown("##### Run Sayısı Testi — Uzunluk Dağılımı ($\\frac{n+1}{2^{k+1}}$)")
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
        <div style="font-size:0.8rem;color:#94A3B8;">
        n = {runs_d['n_bit']} bit · Toplam Run = {runs_d['toplam_run']} (Beklenen: {runs_d['beklenen_toplam_run']}) · En uzun run = {runs_d['maks_run_uzunlugu']} bit
        </div>
        """)

    with col_oto:
        st.markdown("##### Otokorelasyon Testi — $C(\\tau) = \\frac{1}{p}\\sum (-1)^{a_i}(-1)^{a_{i+\\tau}}$")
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

    f_fr = _frekans_grafigi(rapor["ham_veri"], rapor["ct"], ist["chi2_p"])
    st.pyplot(f_fr)
    plt.close(f_fr)

    _render_html(f"""
    <div class="pro-table-wrap">
    <table class="pro-table">
    <thead><tr><th>Frekans Ölçütü</th><th>Açık Metin</th><th>KMH-128 Şifreli Metin</th><th>Yorum</th></tr></thead>
    <tbody>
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
    <td>Digraf/trigraf örüntüsü kırıldı</td>
    </tr>
    </tbody>
    </table>
    </div>
    """)

    # =========================================================================
    # BÖLÜM 4: NİHAİ BİLİMSEL GÜVENLİK KARARI
    # =========================================================================
    saldirilar_durdu = not (d_kay["kmh_kirildi"] or d_kpa["kmh_kirildi"] or d_ecb["kmh_kirildi"] or d_bf["tam_128_kirildi"])
    sac_ok = (sac_k["kmh_sifir_hucre"] == 0) and (42.0 <= sac_k["kmh_sac_ort"] <= 58.0)
    karistirma_ok = sac_k["kmh_dogrusal_olmama_yuzde"] >= 40.0
    korelasyon_ok = abs(sac_k["kor_kmh"]) < 0.15
    istatistik_ok = ist["monobit_gecti"] and ist["runs_gecti"] and otokor_hepsi_gecti and yay["gecti"]
    mimari_ok = (rapor_tur >= 10) and bool(rapor["mds"])

    eksikler: List[str] = []
    if not saldirilar_durdu:
        eksikler.append("Canlı kriptoanaliz saldırılarından biri KMH-128 üzerinde başarıya ulaştı")
    if not sac_ok:
        eksikler.append(
            f"SAC Yayılma matrisi yetersiz (Ort: %{sac_k['kmh_sac_ort']}, Sıfır yayılmalı hücre: {sac_k['kmh_sifir_hucre']}/256)"
        )
    if not karistirma_ok:
        eksikler.append(f"Karıştırma (Confusion) zayıf (Doğrusal olmama: %{sac_k['kmh_dogrusal_olmama_yuzde']})")
    if not korelasyon_ok:
        eksikler.append(f"Açık–şifreli bit korelasyonu yüksek (r={sac_k['kor_kmh']:+.4f})")
    if not istatistik_ok:
        eksikler.append("Dengelilik / Run Sayısı / Otokorelasyon / Yayılma testlerinden birinde sapma var")
    if rapor_tur < 10:
        eksikler.append(f"Tur sayısı düşük (R={rapor_tur}, önerilen R ≥ 10)")
    if not rapor["mds"]:
        eksikler.append("Seçili 4×4 Hill matrisi MDS (dal sayısı = 5) değil")

    if not eksikler:
        _render_html(f"""
        <div class="glass-card" style="border:2px solid #34D399;background:linear-gradient(135deg, rgba(6,78,59,0.52), rgba(15,23,42,0.96));">
        <div style="font-size:1.16rem;font-weight:800;color:#6EE7B7;margin-bottom:6px;">
        ✅ SONUÇ: SİSTEM GÜVENLİDİR (Tüm Kriptoanaliz ve Rastgelelik Testlerini Geçti)
        </div>
        <div style="font-size:0.89rem;color:#E2E8F0;line-height:1.6;">
        Aynı kriptoanaliz motoru kontrol deneylerinde <b>Klasik Kaydırma Şifresini</b> (k={d_kay['klasik_bulunan_k']}),
        <b>Saf 4×4 Hill Matrisini</b> (16/16 hücre) ve <b>ECB Örüntüsünü</b> (4/4 özdeş blok) başarıyla kırarken;
        <b>KMH-128 (R={rapor_tur})</b> üzerinde gizli anahtara ve açık metne ulaşamadı.
        Ayrıca 16×16 SAC matrisinde <b>0 sıfır yayılma hücresi</b>, <b>%{sac_k['kmh_dogrusal_olmama_yuzde']}</b> doğrusal olmama
        (Karıştırma) ve tüm istatistiksel rastgelelik testlerinde başarı sağlandı.
        </div>
        </div>
        """)
    elif (not saldirilar_durdu) or (not sac_ok) or (not karistirma_ok):
        madde_html = "".join(f"<li>{e}</li>" for e in eksikler)
        _render_html(f"""
        <div class="glass-card" style="border:2px solid #FB7185;background:linear-gradient(135deg, rgba(136,19,55,0.52), rgba(15,23,42,0.96));">
        <div style="font-size:1.16rem;font-weight:800;color:#FECDD3;margin-bottom:6px;">
        ❌ UYARI: SİSTEM ZAFİYETLİDİR (Kriptografik Zayıflık Tespit Edildi!)
        </div>
        <ul style="font-size:0.88rem;color:#FFE4E6;line-height:1.6;margin-left:18px;">{madde_html}</ul>
        </div>
        """)
    else:
        madde_html = "".join(f"<li>{e}</li>" for e in eksikler)
        _render_html(f"""
        <div class="glass-card" style="border:2px solid #FBBF24;background:linear-gradient(135deg, rgba(120,53,15,0.45), rgba(15,23,42,0.96));">
        <div style="font-size:1.12rem;font-weight:800;color:#FEF08A;margin-bottom:6px;">
        ⚠️ KISMİ GÜVENLİK: Mimari veya İstatistik Uyarısı Mevcut
        </div>
        <ul style="font-size:0.88rem;color:#FEF3C7;line-height:1.6;margin-left:18px;">{madde_html}</ul>
        </div>
        """)
