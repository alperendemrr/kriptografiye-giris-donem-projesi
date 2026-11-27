import os
from typing import Any, Dict, List, Optional, Tuple

# =============================================================================
# 1. STANDART AES S-KUTUSU VE SONLU CİSİM GF(2^8) ARİTMETİĞİ
# İndirgenemez Polinom: p(x) = x^8 + x^4 + x^3 + x + 1 (0x11B)
# =============================================================================

AES_SBOX: List[int] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]

INV_SBOX: List[int] = [0] * 256
for _i, _v in enumerate(AES_SBOX):
    INV_SBOX[_v] = _i

Matris4x4 = List[List[int]]

# Varsayılan 4x4 MDS Hill Matrisi (AES MixColumns matrisi, GF(2^8)'de det = 0x01)
VARSAYILAN_HILL_4X4: Matris4x4 = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]


def gf_mul(a: int, b: int) -> int:
    """GF(2^8) üzerinde mod p(x) = x^8 + x^4 + x^3 + x + 1 (0x11B) polinom çarpımı."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def gf_pow(a: int, exp: int) -> int:
    """GF(2^8) üzerinde hızlı modüler üs alma (a^-1 = a^254)."""
    res = 1
    base = a & 0xFF
    while exp > 0:
        if exp & 1:
            res = gf_mul(res, base)
        base = gf_mul(base, base)
        exp >>= 1
    return res


def gf_inv(a: int) -> int:
    """GF(2^8) üzerinde çarpımsal ters (0 hariç tüm elemanların tersi vardır)."""
    if (a & 0xFF) == 0:
        raise ZeroDivisionError("GF(2^8)'de 0 elemanının çarpımsal tersi yoktur.")
    return gf_pow(a, 254)


# =============================================================================
# 2. 128-BIT DOĞRUSAL OLMAYAN FİLTRELİ LFSR (FİLTRE ÜRETECİ)
# İlkel Polinom : p(x) = x^128 + x^29 + x^27 + x^2 + 1  (Periyot: 2^128 - 1)
# Geribesleme   : f = x_1 XOR x_3 XOR x_28 XOR x_30
# Doğrusal Olmayan Filtre: k = SBox(b_çıktı) XOR SBox(b_son)
# =============================================================================

class LFSR128:
    def __init__(self, baslangic_hex: str):
        temiz = baslangic_hex.strip().replace(" ", "").upper()
        if len(temiz) != 32:
            raise ValueError("128-bit LFSR başlangıç anahtarı tam 32 Hex karakter (0-9, A-F) olmalıdır.")
        try:
            deger = int(temiz, 16)
        except ValueError as exc:
            raise ValueError("LFSR anahtarı yalnızca geçerli Hex karakterler (0-9, A-F) içermelidir.") from exc
        if deger == 0:
            raise ValueError("LFSR başlangıç fazı tamamen 0 olamaz.")

        self.baslangic_hex = temiz
        # durum[0] = x_1 (en soldaki bit), durum[127] = x_128 (en sağdaki bit)
        self.durum: List[int] = [(deger >> (127 - i)) & 1 for i in range(128)]

        # 128-bit ısınma turu (seyrek/zayıf anahtarların etkisini dağıtır)
        for _ in range(128):
            self.sonraki_bit()

    def sonraki_bit(self) -> int:
        cikti = self.durum[0]
        geribesleme = self.durum[0] ^ self.durum[2] ^ self.durum[27] ^ self.durum[29]
        self.durum = self.durum[1:] + [geribesleme]
        return cikti

    def durum_hex(self) -> str:
        val = 0
        for b in self.durum:
            val = (val << 1) | b
        return f"{val:032X}"

    def son_byte(self) -> int:
        val = 0
        for b in self.durum[120:128]:
            val = (val << 1) | b
        return val

    def sonraki_filtreli_byte_izli(self) -> Dict[str, Any]:
        """8 saat darbesi ile 1 ham byte üretir ve doğrusal olmayan S-Box filtresinden geçirir."""
        onceki_durum = self.durum_hex()
        ham_bitler: List[int] = []
        ham_byte = 0
        for _ in range(8):
            bit = self.sonraki_bit()
            ham_bitler.append(bit)
            ham_byte = (ham_byte << 1) | bit

        sag_byte = self.son_byte()
        s_ham = AES_SBOX[ham_byte]
        s_sag = AES_SBOX[sag_byte]
        filtreli = s_ham ^ s_sag

        return {
            "onceki_durum": onceki_durum,
            "sonraki_durum": self.durum_hex(),
            "ham_bitler": "".join(str(b) for b in ham_bitler),
            "ham_byte": ham_byte,
            "sag_byte": sag_byte,
            "sbox_ham": s_ham,
            "sbox_sag": s_sag,
            "anahtar_byte": filtreli,
        }


# =============================================================================
# 3. GF(2^8) ÜZERİNDE 4x4 MATRİS İŞLEMLERİ, DETERMINANT VE GAUSS-JORDAN TERSİ
# =============================================================================

def matris_carp_gf(A: Matris4x4, B: Matris4x4) -> Matris4x4:
    """İki 4x4 matrisin GF(2^8) sonlu cismi üzerinde çarpımı."""
    sonuc = [[0] * 4 for _ in range(4)]
    for i in range(4):
        for j in range(4):
            acc = 0
            for k in range(4):
                acc ^= gf_mul(A[i][k], B[k][j])
            sonuc[i][j] = acc
    return sonuc


def matris_xor(A: Matris4x4, B: Matris4x4) -> Matris4x4:
    return [[A[i][j] ^ B[i][j] for j in range(4)] for i in range(4)]


def matris_transpoz(S: Matris4x4) -> Matris4x4:
    return [[S[j][i] for j in range(4)] for i in range(4)]


def hill_matris_analiz_gf(A: Matris4x4) -> Dict[str, Any]:
    """
    4x4 matrisin GF(2^8) üzerinde determinantını ve tersini (Gauss-Jordan ile) hesaplar.
    GF(2^8) bir cisim olduğu için tersinirlik şartı yalnızca det(A) != 0 olmasıdır.
    """
    M = [[A[r][c] & 0xFF for c in range(4)] + [1 if r == c else 0 for c in range(4)] for r in range(4)]
    det = 1

    for col in range(4):
        pivot_row = -1
        for r in range(col, 4):
            if M[r][col] != 0:
                pivot_row = r
                break

        if pivot_row == -1:
            return {
                "tersinir": False,
                "det_gf": 0,
                "A_ters": None,
                "dogrulama": None,
            }

        if pivot_row != col:
            M[col], M[pivot_row] = M[pivot_row], M[col]

        piv_val = M[col][col]
        det = gf_mul(det, piv_val)
        inv_piv = gf_inv(piv_val)
        M[col] = [gf_mul(x, inv_piv) for x in M[col]]

        for r in range(4):
            if r != col and M[r][col] != 0:
                factor = M[r][col]
                M[r] = [M[r][k] ^ gf_mul(factor, M[col][k]) for k in range(8)]

    A_ters: Matris4x4 = [M[r][4:8] for r in range(4)]
    temiz_A: Matris4x4 = [[A[r][c] & 0xFF for c in range(4)] for r in range(4)]
    dogrulama = matris_carp_gf(temiz_A, A_ters)
    return {
        "tersinir": True,
        "det_gf": det,
        "A_ters": A_ters,
        "dogrulama": dogrulama,
    }


def blok_to_matris(blok: bytes) -> Matris4x4:
    return [[blok[4 * r + c] for c in range(4)] for r in range(4)]


def matris_to_blok(S: Matris4x4) -> bytes:
    return bytes(S[r][c] for r in range(4) for c in range(4))


def tamamlama_ekle(veri: bytes) -> bytes:
    """16-byte (128-bit) blok boyutu için PKCS#7 tamamlaması."""
    eksik = 16 - (len(veri) % 16)
    return veri + bytes([eksik] * eksik)


def tamamlama_kaldir(veri: bytes) -> bytes:
    if not veri or len(veri) % 16 != 0:
        raise ValueError("Geçersiz şifreli veri uzunluğu (16 byte'ın katı olmalıdır).")
    eklenen = veri[-1]
    if eklenen < 1 or eklenen > 16 or veri[-eklenen:] != bytes([eklenen] * eklenen):
        raise ValueError("Tamamlama doğrulanamadı (yanlış anahtar, yanlış IV veya bozulmuş veri).")
    return veri[:-eklenen]


# =============================================================================
# 4. KMH-128 MODERN HİBRİT BLOK ŞİFRE MOTORU (128-BIT CBC + 10 TUR + GF(2^8))
# =============================================================================

class KMH128:
    def __init__(self, hill_A: Matris4x4, lfsr_hex: str, tur_sayisi: int = 10):
        self.tur_sayisi = tur_sayisi
        self.A: Matris4x4 = [[hill_A[r][c] & 0xFF for c in range(4)] for r in range(4)]
        self.hill_bilgi = hill_matris_analiz_gf(self.A)
        if not self.hill_bilgi["tersinir"]:
            raise ValueError("Hill matrisi GF(2^8) üzerinde tersinir değil (det(A) = 0)!")
        self.A_ters: Matris4x4 = self.hill_bilgi["A_ters"]

        # 128-bit doğrusal olmayan filtreli LFSR ile (tur_sayisi + 1) adet 4x4 anahtar üret
        self.lfsr = LFSR128(lfsr_hex)
        self.tur_anahtarlari: List[Matris4x4] = []
        self.anahtar_uretim_izi: List[List[Dict[str, Any]]] = []

        for _ in range(tur_sayisi + 1):
            kayitlar = [self.lfsr.sonraki_filtreli_byte_izli() for _ in range(16)]
            bytelar = bytes(k["anahtar_byte"] for k in kayitlar)
            self.tur_anahtarlari.append(blok_to_matris(bytelar))
            self.anahtar_uretim_izi.append(kayitlar)

        self.son_anahtar: Matris4x4 = self.tur_anahtarlari[tur_sayisi]

    def sifrele_blok(self, blok: bytes) -> bytes:
        S = blok_to_matris(blok)
        for t in range(self.tur_sayisi):
            S = matris_xor(S, self.tur_anahtarlari[t])                        # 1. LFSR Anahtarı (XOR)
            S = [[AES_SBOX[S[r][c]] for c in range(4)] for r in range(4)]     # 2. AES S-Kutusu
            S = matris_transpoz(matris_carp_gf(self.A, S))                    # 3. GF(2^8) Hill + Transpoz
        S = matris_xor(S, self.son_anahtar)                                   # Son Beyazlatma
        return matris_to_blok(S)

    def coz_blok(self, blok: bytes) -> bytes:
        S = blok_to_matris(blok)
        S = matris_xor(S, self.son_anahtar)                                   # Son Beyazlatma Tersi
        for t in range(self.tur_sayisi - 1, -1, -1):
            S = matris_carp_gf(self.A_ters, matris_transpoz(S))               # 1. Transpoz + Ters Hill
            S = [[INV_SBOX[S[r][c]] for c in range(4)] for r in range(4)]     # 2. Ters AES S-Kutusu
            S = matris_xor(S, self.tur_anahtarlari[t])                        # 3. LFSR Anahtarı (XOR)
        return matris_to_blok(S)

    def sifrele_cbc(self, veri: bytes, iv: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        if iv is None:
            iv = os.urandom(16)
        if len(iv) != 16:
            raise ValueError("IV (Başlangıç Vektörü) tam 16 byte (32 Hex karakter) olmalıdır.")
        tam = tamamlama_ekle(veri)
        onceki = iv
        cikti: List[bytes] = []
        for i in range(0, len(tam), 16):
            girdi = bytes(a ^ b for a, b in zip(tam[i:i + 16], onceki))
            sifreli_blok = self.sifrele_blok(girdi)
            cikti.append(sifreli_blok)
            onceki = sifreli_blok
        return iv, b"".join(cikti)

    def coz_cbc(self, sifreli: bytes, iv: bytes) -> bytes:
        if len(iv) != 16:
            raise ValueError("IV (Başlangıç Vektörü) tam 16 byte (32 Hex karakter) olmalıdır.")
        if not sifreli or len(sifreli) % 16 != 0:
            raise ValueError("Şifreli metin 16 byte'ın katı olmalıdır.")
        onceki = iv
        cikti: List[bytes] = []
        for i in range(0, len(sifreli), 16):
            blok = sifreli[i:i + 16]
            cozulen = self.coz_blok(blok)
            cikti.append(bytes(a ^ b for a, b in zip(cozulen, onceki)))
            onceki = blok
        return tamamlama_kaldir(b"".join(cikti))

    def sifrele_blok_izli(self, blok: bytes) -> Tuple[bytes, Dict[str, Any]]:
        S = blok_to_matris(blok)
        giris = S
        turlar: List[Dict[str, Any]] = []
        for t in range(self.tur_sayisi):
            s_giris = S
            s_xor = matris_xor(s_giris, self.tur_anahtarlari[t])
            s_sbox = [[AES_SBOX[s_xor[r][c]] for c in range(4)] for r in range(4)]
            s_hill_ham = matris_carp_gf(self.A, s_sbox)
            s_hill = matris_transpoz(s_hill_ham)
            turlar.append({
                "tur": t + 1,
                "giris": s_giris,
                "K": self.tur_anahtarlari[t],
                "xor_sonrasi": s_xor,
                "sbox_sonrasi": s_sbox,
                "hill_ham": s_hill_ham,
                "hill_sonrasi": s_hill,
            })
            S = s_hill
        s_son = matris_xor(S, self.son_anahtar)
        return matris_to_blok(s_son), {
            "giris": giris,
            "turlar": turlar,
            "son_anahtar": self.son_anahtar,
            "cikti": s_son,
        }

    def coz_blok_izli(self, blok: bytes) -> Tuple[bytes, Dict[str, Any]]:
        S = blok_to_matris(blok)
        giris = S
        s_son_ters = matris_xor(S, self.son_anahtar)
        S = s_son_ters
        turlar: List[Dict[str, Any]] = []
        for t in range(self.tur_sayisi - 1, -1, -1):
            s_giris = S
            s_trans = matris_transpoz(s_giris)
            s_hill_ters = matris_carp_gf(self.A_ters, s_trans)
            s_sbox_ters = [[INV_SBOX[s_hill_ters[r][c]] for c in range(4)] for r in range(4)]
            s_xor_ters = matris_xor(s_sbox_ters, self.tur_anahtarlari[t])
            turlar.append({
                "tur": t + 1,
                "giris": s_giris,
                "transpoz_sonrasi": s_trans,
                "hill_ters_sonrasi": s_hill_ters,
                "sbox_ters_sonrasi": s_sbox_ters,
                "K": self.tur_anahtarlari[t],
                "xor_ters_sonrasi": s_xor_ters,
            })
            S = s_xor_ters
        return matris_to_blok(S), {
            "giris": giris,
            "son_anahtar": self.son_anahtar,
            "son_xor_tersi": s_son_ters,
            "turlar": turlar,
            "cikti": S,
        }

    def tam_iz_olustur(self, veri: bytes, iv: Optional[bytes] = None) -> Dict[str, Any]:
        """CBC kipiyle tüm 128-bit blokların şifreleme ve çözme izini uçtan uca üretir."""
        tam = tamamlama_ekle(veri)
        eklenen = tam[-1]
        if iv is None:
            iv = bytes(range(0x10, 0x20))  # Okunaklı örnek 16-byte IV

        blok_izleri: List[Dict[str, Any]] = []
        onceki = iv
        sifreli_parcalar: List[bytes] = []
        cozulen_parcalar: List[bytes] = []

        for idx in range(0, len(tam), 16):
            p_blok = tam[idx:idx + 16]
            xor_giris = bytes(a ^ b for a, b in zip(p_blok, onceki))

            c_blok, sif_iz = self.sifrele_blok_izli(xor_giris)
            sifreli_parcalar.append(c_blok)

            ham_coz, coz_iz = self.coz_blok_izli(c_blok)
            rec_blok = bytes(a ^ b for a, b in zip(ham_coz, onceki))
            cozulen_parcalar.append(rec_blok)

            blok_izleri.append({
                "blok_no": (idx // 16) + 1,
                "acik_blok": p_blok,
                "acik_matris": blok_to_matris(p_blok),
                "cbc_onceki": blok_to_matris(onceki),
                "sifreleme_izi": sif_iz,
                "sifreli_blok": c_blok,
                "cozme_izi": coz_iz,
                "geri_blok": rec_blok,
                "geri_matris": blok_to_matris(rec_blok),
                "eslesti": p_blok == rec_blok,
            })
            onceki = c_blok

        tam_sifreli = b"".join(sifreli_parcalar)
        tam_cozulen = tamamlama_kaldir(b"".join(cozulen_parcalar))
        return {
            "ham_veri": veri,
            "tamamlanmis_veri": tam,
            "eklenen_padding": eklenen,
            "iv": iv,
            "sifreli_veri": tam_sifreli,
            "cozulen_veri": tam_cozulen,
            "bloklar": blok_izleri,
        }


# =============================================================================
# 5. GÜVENLİK VE İSTATİSTİKSEL TESTLER (DERS MÜFREDATI)
# =============================================================================

def bytelari_bitlere_cevir(veri: bytes) -> List[int]:
    return [(b >> (7 - i)) & 1 for b in veri for i in range(8)]


def cig_etkisi_testi(sifreleyici: KMH128, veri: bytes) -> float:
    """Açık metinde tek 1 bit değişince şifreli metnin yüzde kaç bitinin değiştiğini ölçer."""
    if not veri:
        return 0.0
    iv = bytes(range(0x10, 0x20))
    _, c1 = sifreleyici.sifrele_cbc(veri, iv=iv)
    degismis = bytearray(veri)
    degismis[0] ^= 0x01
    _, c2 = sifreleyici.sifrele_cbc(bytes(degismis), iv=iv)

    farkli_bit = sum(bin(a ^ b).count("1") for a, b in zip(c1, c2))
    return (farkli_bit / (len(c1) * 8)) * 100.0


def istatistiksel_testler(veri: bytes) -> Dict[str, Any]:
    """Dengelilik, Run Sayısı ve Otokorelasyon testleri."""
    bitler = bytelari_bitlere_cevir(veri)
    n = len(bitler)
    if n == 0:
        return {}
    birler = sum(bitler)
    sifirlar = n - birler

    run_sayisi = 1 + sum(1 for i in range(1, n) if bitler[i] != bitler[i - 1])
    beklenen_run = (n + 1) / 2

    isaretli = [1 if b == 0 else -1 for b in bitler]
    otokorelasyon: Dict[int, float] = {}
    for tau in range(1, 6):
        c_tau = sum(isaretli[i] * isaretli[(i + tau) % n] for i in range(n)) / n
        otokorelasyon[tau] = round(c_tau, 4)

    return {
        "toplam_bit": n,
        "bir_sayisi": birler,
        "sifir_sayisi": sifirlar,
        "bir_orani_%": round((birler / n) * 100, 2),
        "run_sayisi": run_sayisi,
        "beklenen_run": beklenen_run,
        "otokorelasyon": otokorelasyon,
    }


if __name__ == "__main__":
    ornek_lfsr = "A3F19C4E7B20D58614E9B3C2705A8D6F"
    motor = KMH128(VARSAYILAN_HILL_4X4, ornek_lfsr, tur_sayisi=10)
    mesaj = "Akdeniz Üniversitesi Matematik Bölümü — KMH-128 Testi 🔐"
    iv, ct = motor.sifrele_cbc(mesaj.encode("utf-8"))
    cozulen = motor.coz_cbc(ct, iv).decode("utf-8")
    print("Doğrulama :", "BAŞARILI" if cozulen == mesaj else "HATA")
    print(f"Çığ Etkisi: %{cig_etkisi_testi(motor, mesaj.encode('utf-8')):.2f}")