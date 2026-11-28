import hashlib
import hmac
import math
import secrets
from typing import Any, Dict, List, Optional, Tuple

# =============================================================================
# 1. STANDART AES S-KUTUSU VE SONLU CİSİM GF(2^8) ARİTMETİĞİ
# İndirgenemez Polinom: p(x) = x^8 + x^4 + x^3 + x + 1 (0x11B)
# Eğitim ve deneysel hibrit blok şifre prototipi (KMH-128)
# =============================================================================

AES_SBOX: Tuple[int, ...] = (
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
)

_inv_tmp = [0] * 256
for _i, _v in enumerate(AES_SBOX):
    _inv_tmp[_v] = _i
INV_SBOX: Tuple[int, ...] = tuple(_inv_tmp)

Matris4x4 = List[List[int]]

# Varsayılan 4x4 MDS Hill Matrisi (AES MixColumns, GF(2^8)'de det = 0x01, dal sayısı = 5)
VARSAYILAN_HILL_4X4: Matris4x4 = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]

_MASK_128 = (1 << 128) - 1

# Sabit hata mesajı (Padding Oracle saldırısına karşı hata ayrımını engeller)
_DOGRULAMA_HATASI = (
    "Doğrulama başarısız: anahtar, IV, bütünlük etiketi (HMAC) veya şifreli veri hatalı."
)


def _gf_mul_ham(a: int, b: int) -> int:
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


# 256x256 önceden hesaplanmış GF(2^8) çarpım tablosu (saf Python'da yüksek hız)
_GF_MUL_TABLE: Tuple[Tuple[int, ...], ...] = tuple(
    tuple(_gf_mul_ham(a, b) for b in range(256)) for a in range(256)
)


def gf_mul(a: int, b: int) -> int:
    """GF(2^8) üzerinde tablo tabanlı hızlı polinom çarpımı."""
    return _GF_MUL_TABLE[a & 0xFF][b & 0xFF]


def gf_pow(a: int, exp: int) -> int:
    """GF(2^8) üzerinde hızlı modüler üs alma (a^-1 = a^254)."""
    res = 1
    base = a & 0xFF
    while exp > 0:
        if exp & 1:
            res = _GF_MUL_TABLE[res][base]
        base = _GF_MUL_TABLE[base][base]
        exp >>= 1
    return res


def gf_inv(a: int) -> int:
    """GF(2^8) üzerinde çarpımsal ters (0 hariç tüm elemanların tersi vardır)."""
    a &= 0xFF
    if a == 0:
        raise ZeroDivisionError("GF(2^8)'de 0 elemanının çarpımsal tersi yoktur.")
    return gf_pow(a, 254)


# =============================================================================
# 2. 128-BIT DOĞRUSAL OLMAYAN FİLTRELİ LFSR (TEK TAMSAYI + SHA-256 TOHUM YOĞURMA)
# İlkel Polinom : p(x) = x^128 + x^29 + x^27 + x^2 + 1  (Periyot: 2^128 - 1)
# Geribesleme   : f = x_1 XOR x_3 XOR x_28 XOR x_30
# Doğrusal Olmayan Filtre: k = SBox(B_1) XOR SBox(B_16)
# =============================================================================

class LFSR128:
    def __init__(self, baslangic_hex: str):
        temiz = baslangic_hex.strip().replace(" ", "").upper()
        if len(temiz) != 32:
            raise ValueError("128-bit LFSR başlangıç anahtarı tam 32 Hex karakter (0-9, A-F) olmalıdır.")
        try:
            ham_bytelar = bytes.fromhex(temiz)
        except ValueError as exc:
            raise ValueError("LFSR anahtarı yalnızca geçerli Hex karakterler (0-9, A-F) içermelidir.") from exc
        if int.from_bytes(ham_bytelar, "big") == 0:
            raise ValueError("LFSR başlangıç anahtarı tamamen 0 olamaz.")

        self.baslangic_hex = temiz

        # Seyrek (bol sıfırlı) kullanıcı tohumlarını dengelemek için SHA-256 ile 128-bit yoğurma
        yogurulmus = hashlib.sha256(b"KMH128-LFSR-SEED|" + ham_bytelar).digest()[:16]
        deger = int.from_bytes(yogurulmus, "big")
        if deger == 0:
            deger = 1

        self.tohum_hex = f"{deger:032X}"
        # Tek 128-bit tamsayı durum (bit 127 = x_1 en soldaki bit, bit 0 = x_128 en sağdaki bit)
        self.durum: int = deger

        # 128 saat darbesi ısınma turu
        for _ in range(128):
            self.sonraki_bit()

    def sonraki_bit(self) -> int:
        s = self.durum
        cikti = (s >> 127) & 1
        geribesleme = ((s >> 127) ^ (s >> 125) ^ (s >> 100) ^ (s >> 98)) & 1
        self.durum = ((s << 1) & _MASK_128) | geribesleme
        return cikti

    def durum_hex(self) -> str:
        return f"{self.durum:032X}"

    def son_byte(self) -> int:
        return self.durum & 0xFF

    def sonraki_filtreli_byte_izli(self) -> Dict[str, Any]:
        """8 saat darbesi ile 1 ham byte üretir ve doğrusal olmayan S-Box filtresinden geçirir."""
        onceki_durum = self.durum_hex()
        ham_byte = 0
        for _ in range(8):
            ham_byte = (ham_byte << 1) | self.sonraki_bit()

        sag_byte = self.durum & 0xFF
        s_ham = AES_SBOX[ham_byte]
        s_sag = AES_SBOX[sag_byte]
        filtreli = s_ham ^ s_sag

        return {
            "onceki_durum": onceki_durum,
            "sonraki_durum": self.durum_hex(),
            "ham_bitler": f"{ham_byte:08b}",
            "ham_byte": ham_byte,
            "sag_byte": sag_byte,
            "sbox_ham": s_ham,
            "sbox_sag": s_sag,
            "anahtar_byte": filtreli,
        }


# =============================================================================
# 3. GF(2^8) ÜZERİNDE 4x4 MATRİS İŞLEMLERİ, DETERMINANT, TERS VE MDS KONTROLÜ
# =============================================================================

def matris_carp_gf(A: Matris4x4, B: Matris4x4) -> Matris4x4:
    """İki 4x4 matrisin GF(2^8) sonlu cismi üzerinde çarpımı."""
    t = _GF_MUL_TABLE
    sonuc = [[0] * 4 for _ in range(4)]
    for i in range(4):
        ai0, ai1, ai2, ai3 = A[i][0] & 0xFF, A[i][1] & 0xFF, A[i][2] & 0xFF, A[i][3] & 0xFF
        t0, t1, t2, t3 = t[ai0], t[ai1], t[ai2], t[ai3]
        for j in range(4):
            sonuc[i][j] = (
                t0[B[0][j] & 0xFF]
                ^ t1[B[1][j] & 0xFF]
                ^ t2[B[2][j] & 0xFF]
                ^ t3[B[3][j] & 0xFF]
            )
    return sonuc


def matris_xor(A: Matris4x4, B: Matris4x4) -> Matris4x4:
    return [[A[i][j] ^ B[i][j] for j in range(4)] for i in range(4)]


def matris_transpoz(S: Matris4x4) -> Matris4x4:
    return [[S[j][i] for j in range(4)] for i in range(4)]


def _det2_gf(a: int, b: int, c: int, d: int) -> int:
    return _GF_MUL_TABLE[a][d] ^ _GF_MUL_TABLE[b][c]


def _det3_gf(
    a00: int, a01: int, a02: int,
    a10: int, a11: int, a12: int,
    a20: int, a21: int, a22: int,
) -> int:
    t = _GF_MUL_TABLE
    m0 = t[a11][a22] ^ t[a12][a21]
    m1 = t[a10][a22] ^ t[a12][a20]
    m2 = t[a10][a21] ^ t[a11][a20]
    return t[a00][m0] ^ t[a01][m1] ^ t[a02][m2]


def mds_kontrol_gf(A: Matris4x4, det4_gf: int) -> bool:
    """
    4x4 matrisin GF(2^8) üzerinde MDS (Maksimum Ayrılabilir Uzaklık, dal sayısı = 5)
    olup olmadığını tüm 69 kare alt matrisin (1x1, 2x2, 3x3, 4x4) determinantını kontrol ederek belirler.
    """
    if det4_gf == 0:
        return False

    # 1x1 alt matrisler (16 adet): hiçbir eleman 0 olamaz
    for r in range(4):
        for c in range(4):
            if A[r][c] == 0:
                return False

    # 2x2 alt matrisler (36 adet)
    for r1 in range(4):
        for r2 in range(r1 + 1, 4):
            for c1 in range(4):
                for c2 in range(c1 + 1, 4):
                    if _det2_gf(A[r1][c1], A[r1][c2], A[r2][c1], A[r2][c2]) == 0:
                        return False

    # 3x3 alt matrisler (16 adet)
    uc_secimler = ((0, 1, 2), (0, 1, 3), (0, 2, 3), (1, 2, 3))
    for r0, r1, r2 in uc_secimler:
        for c0, c1, c2 in uc_secimler:
            if _det3_gf(
                A[r0][c0], A[r0][c1], A[r0][c2],
                A[r1][c0], A[r1][c1], A[r1][c2],
                A[r2][c0], A[r2][c1], A[r2][c2],
            ) == 0:
                return False

    return True


def hill_matris_analiz_gf(A: Matris4x4) -> Dict[str, Any]:
    """
    4x4 matrisin GF(2^8) üzerinde determinantını, Gauss-Jordan tersini ve MDS özelliğini hesaplar.
    """
    temiz_A: Matris4x4 = [[A[r][c] & 0xFF for c in range(4)] for r in range(4)]
    M = [temiz_A[r][:] + [1 if r == c else 0 for c in range(4)] for r in range(4)]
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
                "mds": False,
                "det_gf": 0,
                "A_ters": None,
                "dogrulama": None,
            }

        if pivot_row != col:
            M[col], M[pivot_row] = M[pivot_row], M[col]

        piv_val = M[col][col]
        det = _GF_MUL_TABLE[det][piv_val]
        inv_piv = gf_inv(piv_val)
        inv_row = _GF_MUL_TABLE[inv_piv]
        M[col] = [inv_row[x] for x in M[col]]

        for r in range(4):
            if r != col and M[r][col] != 0:
                f_row = _GF_MUL_TABLE[M[r][col]]
                M[r] = [M[r][k] ^ f_row[M[col][k]] for k in range(8)]

    A_ters: Matris4x4 = [M[r][4:8] for r in range(4)]
    dogrulama = matris_carp_gf(temiz_A, A_ters)
    mds_ok = mds_kontrol_gf(temiz_A, det)
    return {
        "tersinir": True,
        "mds": mds_ok,
        "det_gf": det,
        "A_ters": A_ters,
        "dogrulama": dogrulama,
    }


def rastgele_mds_matris_uret() -> Matris4x4:
    """Kriptografik `secrets` modülüyle GF(2^8) üzerinde garantili 4x4 MDS matris üretir."""
    while True:
        M: Matris4x4 = [[1 + secrets.randbelow(255) for _ in range(4)] for _ in range(4)]
        if hill_matris_analiz_gf(M)["mds"]:
            return M


def rastgele_anahtar_uret() -> str:
    """Kriptografik `secrets` modülüyle sıfırdan farklı 128-bit (32 Hex) anahtar üretir."""
    while True:
        val = secrets.randbits(128)
        if val != 0:
            return f"{val:032X}"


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
        raise ValueError(_DOGRULAMA_HATASI)
    eklenen = veri[-1]
    if eklenen < 1 or eklenen > 16 or veri[-eklenen:] != bytes([eklenen] * eklenen):
        raise ValueError(_DOGRULAMA_HATASI)
    return veri[:-eklenen]


# =============================================================================
# 4. KMH-128 HİBRİT BLOK ŞİFRE MOTORU (CBC + ENCRYPT-THEN-MAC + T-TABLOLARI)
# =============================================================================

class KMH128:
    def __init__(self, hill_A: Matris4x4, lfsr_hex: str, tur_sayisi: int = 10):
        if not (1 <= tur_sayisi <= 12):
            raise ValueError("Tur sayısı 1 ile 12 arasında olmalıdır.")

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

        # Encrypt-then-MAC (HMAC-SHA256) için ayrı alan-ayırımlı 256-bit MAC anahtarı
        ham_anahtar_b = bytes.fromhex(self.lfsr.baslangic_hex)
        a_bytelar = matris_to_blok(self.A)
        self._mac_anahtari: bytes = hashlib.sha256(
            b"KMH128-HMAC-KEY|" + ham_anahtar_b + a_bytelar
        ).digest()

        # Hızlı blok şifreleme / çözme için düzleştirilmiş anahtarlar ve GF(2^8) T-tabloları
        self._flat_keys: Tuple[Tuple[int, ...], ...] = tuple(
            tuple(self.tur_anahtarlari[t][r][c] for r in range(4) for c in range(4))
            for t in range(tur_sayisi)
        )
        self._flat_son_key: Tuple[int, ...] = tuple(
            self.son_anahtar[r][c] for r in range(4) for c in range(4)
        )

        self._enc_t: Tuple[Tuple[Tuple[int, ...], ...], ...] = tuple(
            tuple(
                tuple(_GF_MUL_TABLE[self.A[i][k]][AES_SBOX[x]] for x in range(256))
                for k in range(4)
            )
            for i in range(4)
        )
        self._dec_t: Tuple[Tuple[Tuple[int, ...], ...], ...] = tuple(
            tuple(
                tuple(_GF_MUL_TABLE[self.A_ters[i][k]][x] for x in range(256))
                for k in range(4)
            )
            for i in range(4)
        )

    def hmac_hesapla(self, iv: bytes, sifreli: bytes) -> bytes:
        """Encrypt-then-MAC bütünlük etiketi: HMAC-SHA256(K_mac, üstbilgi || IV || şifreli)."""
        veri = b"KMH128-CBC-v2|" + bytes([self.tur_sayisi]) + iv + sifreli
        return hmac.new(self._mac_anahtari, veri, hashlib.sha256).digest()

    def sifrele_blok(self, blok: bytes) -> bytes:
        """Tablo tabanlı hızlı 128-bit blok şifreleme (izli sürümle bit-birebir aynı)."""
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15 = blok
        et = self._enc_t
        t00, t01, t02, t03 = et[0]
        t10, t11, t12, t13 = et[1]
        t20, t21, t22, t23 = et[2]
        t30, t31, t32, t33 = et[3]

        for kt in self._flat_keys:
            # Sütun 0 -> Transpoz sonrası Satır 0 (0..3)
            x0, x1, x2, x3 = b0 ^ kt[0], b4 ^ kt[4], b8 ^ kt[8], b12 ^ kt[12]
            n0 = t00[x0] ^ t01[x1] ^ t02[x2] ^ t03[x3]
            n1 = t10[x0] ^ t11[x1] ^ t12[x2] ^ t13[x3]
            n2 = t20[x0] ^ t21[x1] ^ t22[x2] ^ t23[x3]
            n3 = t30[x0] ^ t31[x1] ^ t32[x2] ^ t33[x3]

            # Sütun 1 -> Transpoz sonrası Satır 1 (4..7)
            x0, x1, x2, x3 = b1 ^ kt[1], b5 ^ kt[5], b9 ^ kt[9], b13 ^ kt[13]
            n4 = t00[x0] ^ t01[x1] ^ t02[x2] ^ t03[x3]
            n5 = t10[x0] ^ t11[x1] ^ t12[x2] ^ t13[x3]
            n6 = t20[x0] ^ t21[x1] ^ t22[x2] ^ t23[x3]
            n7 = t30[x0] ^ t31[x1] ^ t32[x2] ^ t33[x3]

            # Sütun 2 -> Transpoz sonrası Satır 2 (8..11)
            x0, x1, x2, x3 = b2 ^ kt[2], b6 ^ kt[6], b10 ^ kt[10], b14 ^ kt[14]
            n8 = t00[x0] ^ t01[x1] ^ t02[x2] ^ t03[x3]
            n9 = t10[x0] ^ t11[x1] ^ t12[x2] ^ t13[x3]
            n10 = t20[x0] ^ t21[x1] ^ t22[x2] ^ t23[x3]
            n11 = t30[x0] ^ t31[x1] ^ t32[x2] ^ t33[x3]

            # Sütun 3 -> Transpoz sonrası Satır 3 (12..15)
            x0, x1, x2, x3 = b3 ^ kt[3], b7 ^ kt[7], b11 ^ kt[11], b15 ^ kt[15]
            n12 = t00[x0] ^ t01[x1] ^ t02[x2] ^ t03[x3]
            n13 = t10[x0] ^ t11[x1] ^ t12[x2] ^ t13[x3]
            n14 = t20[x0] ^ t21[x1] ^ t22[x2] ^ t23[x3]
            n15 = t30[x0] ^ t31[x1] ^ t32[x2] ^ t33[x3]

            b0, b1, b2, b3, b4, b5, b6, b7 = n0, n1, n2, n3, n4, n5, n6, n7
            b8, b9, b10, b11, b12, b13, b14, b15 = n8, n9, n10, n11, n12, n13, n14, n15

        kf = self._flat_son_key
        return bytes((
            b0 ^ kf[0], b1 ^ kf[1], b2 ^ kf[2], b3 ^ kf[3],
            b4 ^ kf[4], b5 ^ kf[5], b6 ^ kf[6], b7 ^ kf[7],
            b8 ^ kf[8], b9 ^ kf[9], b10 ^ kf[10], b11 ^ kf[11],
            b12 ^ kf[12], b13 ^ kf[13], b14 ^ kf[14], b15 ^ kf[15],
        ))

    def coz_blok(self, blok: bytes) -> bytes:
        """Tablo tabanlı hızlı 128-bit blok çözme (izli sürümle bit-birebir aynı)."""
        kf = self._flat_son_key
        b0 = blok[0] ^ kf[0]; b1 = blok[1] ^ kf[1]; b2 = blok[2] ^ kf[2]; b3 = blok[3] ^ kf[3]
        b4 = blok[4] ^ kf[4]; b5 = blok[5] ^ kf[5]; b6 = blok[6] ^ kf[6]; b7 = blok[7] ^ kf[7]
        b8 = blok[8] ^ kf[8]; b9 = blok[9] ^ kf[9]; b10 = blok[10] ^ kf[10]; b11 = blok[11] ^ kf[11]
        b12 = blok[12] ^ kf[12]; b13 = blok[13] ^ kf[13]; b14 = blok[14] ^ kf[14]; b15 = blok[15] ^ kf[15]

        dt = self._dec_t
        d00, d01, d02, d03 = dt[0]
        d10, d11, d12, d13 = dt[1]
        d20, d21, d22, d23 = dt[2]
        d30, d31, d32, d33 = dt[3]
        inv_s = INV_SBOX

        for kt in reversed(self._flat_keys):
            # Satır 0 -> Transpoz sonrası Sütun 0 -> Çıktı Sütun 0 (0, 4, 8, 12)
            n0 = inv_s[d00[b0] ^ d01[b1] ^ d02[b2] ^ d03[b3]] ^ kt[0]
            n4 = inv_s[d10[b0] ^ d11[b1] ^ d12[b2] ^ d13[b3]] ^ kt[4]
            n8 = inv_s[d20[b0] ^ d21[b1] ^ d22[b2] ^ d23[b3]] ^ kt[8]
            n12 = inv_s[d30[b0] ^ d31[b1] ^ d32[b2] ^ d33[b3]] ^ kt[12]

            # Satır 1 -> Çıktı Sütun 1 (1, 5, 9, 13)
            n1 = inv_s[d00[b4] ^ d01[b5] ^ d02[b6] ^ d03[b7]] ^ kt[1]
            n5 = inv_s[d10[b4] ^ d11[b5] ^ d12[b6] ^ d13[b7]] ^ kt[5]
            n9 = inv_s[d20[b4] ^ d21[b5] ^ d22[b6] ^ d23[b7]] ^ kt[9]
            n13 = inv_s[d30[b4] ^ d31[b5] ^ d32[b6] ^ d33[b7]] ^ kt[13]

            # Satır 2 -> Çıktı Sütun 2 (2, 6, 10, 14)
            n2 = inv_s[d00[b8] ^ d01[b9] ^ d02[b10] ^ d03[b11]] ^ kt[2]
            n6 = inv_s[d10[b8] ^ d11[b9] ^ d12[b10] ^ d13[b11]] ^ kt[6]
            n10 = inv_s[d20[b8] ^ d21[b9] ^ d22[b10] ^ d23[b11]] ^ kt[10]
            n14 = inv_s[d30[b8] ^ d31[b9] ^ d32[b10] ^ d33[b11]] ^ kt[14]

            # Satır 3 -> Çıktı Sütun 3 (3, 7, 11, 15)
            n3 = inv_s[d00[b12] ^ d01[b13] ^ d02[b14] ^ d03[b15]] ^ kt[3]
            n7 = inv_s[d10[b12] ^ d11[b13] ^ d12[b14] ^ d13[b15]] ^ kt[7]
            n11 = inv_s[d20[b12] ^ d21[b13] ^ d22[b14] ^ d23[b15]] ^ kt[11]
            n15 = inv_s[d30[b12] ^ d31[b13] ^ d32[b14] ^ d33[b15]] ^ kt[15]

            b0, b1, b2, b3, b4, b5, b6, b7 = n0, n1, n2, n3, n4, n5, n6, n7
            b8, b9, b10, b11, b12, b13, b14, b15 = n8, n9, n10, n11, n12, n13, n14, n15

        return bytes((
            b0, b1, b2, b3, b4, b5, b6, b7,
            b8, b9, b10, b11, b12, b13, b14, b15,
        ))

    def sifrele_cbc_ham(self, veri: bytes, iv: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """Yalnızca CBC şifreleme (MAC etiketi üretmeden istatistiksel inceleme için)."""
        if iv is None:
            iv = secrets.token_bytes(16)
        if len(iv) != 16:
            raise ValueError("IV (Başlangıç Vektörü) tam 16 byte (32 Hex karakter) olmalıdır.")
        tam = tamamlama_ekle(veri)
        onceki = iv
        cikti: List[bytes] = []
        for i in range(0, len(tam), 16):
            girdi = bytes(a ^ b for a, b in zip(tam[i : i + 16], onceki))
            sifreli_blok = self.sifrele_blok(girdi)
            cikti.append(sifreli_blok)
            onceki = sifreli_blok
        return iv, b"".join(cikti)

    def sifrele_cbc(self, veri: bytes, iv: Optional[bytes] = None) -> Tuple[bytes, bytes, bytes]:
        """
        128-bit CBC + Encrypt-then-MAC (HMAC-SHA256).
        Dönüş: (iv_16B, sifreli_veri, mac_etiketi_32B)
        """
        iv_b, sifreli = self.sifrele_cbc_ham(veri, iv=iv)
        mac_tag = self.hmac_hesapla(iv_b, sifreli)
        return iv_b, sifreli, mac_tag

    def coz_cbc(self, sifreli: bytes, iv: bytes, mac_tag: bytes) -> bytes:
        """
        Önce sabit zamanlı HMAC-SHA256 bütünlük doğrulaması yapar; doğrulanırsa CBC çözer.
        Padding Oracle saldırısını önlemek için tüm hatalarda tek tip mesaj döndürür.
        """
        if (
            len(iv) != 16
            or len(mac_tag) != 32
            or not sifreli
            or len(sifreli) % 16 != 0
        ):
            raise ValueError(_DOGRULAMA_HATASI)

        beklenen_tag = self.hmac_hesapla(iv, sifreli)
        if not hmac.compare_digest(beklenen_tag, mac_tag):
            raise ValueError(_DOGRULAMA_HATASI)

        onceki = iv
        cikti: List[bytes] = []
        for i in range(0, len(sifreli), 16):
            blok = sifreli[i : i + 16]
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
            p_blok = tam[idx : idx + 16]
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
        mac_tag = self.hmac_hesapla(iv, tam_sifreli)
        return {
            "ham_veri": veri,
            "tamamlanmis_veri": tam,
            "eklenen_padding": eklenen,
            "iv": iv,
            "mac_tag": mac_tag,
            "sifreli_veri": tam_sifreli,
            "cozulen_veri": tam_cozulen,
            "bloklar": blok_izleri,
        }


# =============================================================================
# 5. İSTATİSTİKSEL TESTLER (NIST SP 800-22 TARZI p-DEĞERLERİ & HAM BLOK ÇIĞ ETKİSİ)
# =============================================================================

def _gammaincc(a: float, x: float) -> float:
    """Düzenlileştirilmiş üst eksik gama fonksiyonu Q(a, x) — Ki-Kare p-değeri için."""
    if x <= 0.0:
        return 1.0
    if a <= 0.0:
        return 0.0

    log_pref = -x + a * math.log(x) - math.lgamma(a)
    if log_pref < -745.0:
        return 0.0
    pref = math.exp(log_pref)

    if x < a + 1.0:
        # P(a, x) seri açılımı -> Q(a, x) = 1 - P(a, x)
        ap = a
        term = 1.0 / a
        toplam = term
        for _ in range(1, 2000):
            ap += 1.0
            term *= x / ap
            toplam += term
            if abs(term) < abs(toplam) * 1e-13:
                break
        return max(0.0, min(1.0, 1.0 - pref * toplam))

    # Lentz sürekli kesir yöntemiyle doğrudan Q(a, x)
    b = x + 1.0 - a
    c = 1.0 / 1e-30
    d = 1.0 / b
    h = d
    for i in range(1, 2000):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < 1e-30:
            d = 1e-30
        c = b + an / c
        if abs(c) < 1e-30:
            c = 1e-30
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-13:
            break
    return max(0.0, min(1.0, pref * h))


def bytelari_bitlere_cevir(veri: bytes) -> List[int]:
    return [(b >> (7 - i)) & 1 for b in veri for i in range(8)]


def cig_etkisi_blok_testi(
    sifreleyici: KMH128,
    deneme_sayisi: int = 128,
    alpha: float = 0.01,
) -> Dict[str, Any]:
    """
    CBC şişirmesi olmadan doğrudan ham 128-bit blok şifre fonksiyonu (sifrele_blok)
    üzerinde çoklu rastgele 1-bit çevirme denemelerinin ortalama çığ etkisini ölçer.
    """
    if deneme_sayisi < 1:
        deneme_sayisi = 1

    oranlar: List[float] = []
    toplam_fark = 0

    for _ in range(deneme_sayisi):
        blok = secrets.token_bytes(16)
        c1 = sifreleyici.sifrele_blok(blok)

        bit_konum = secrets.randbelow(128)
        degismis = bytearray(blok)
        degismis[bit_konum >> 3] ^= 1 << (bit_konum & 7)
        c2 = sifreleyici.sifrele_blok(bytes(degismis))

        fark = sum((a ^ b).bit_count() for a, b in zip(c1, c2))
        toplam_fark += fark
        oranlar.append((fark / 128.0) * 100.0)

    ort = sum(oranlar) / deneme_sayisi
    varyans = sum((x - ort) ** 2 for x in oranlar) / deneme_sayisi
    std = math.sqrt(varyans)

    # Toplam 128 * deneme_sayisi bit üzerinde Binom(N, 0.5) iki yönlü Z-testi p-değeri
    n_toplam = 128 * deneme_sayisi
    z_skor = abs(2 * toplam_fark - n_toplam) / math.sqrt(n_toplam)
    p_degeri = math.erfc(z_skor / math.sqrt(2.0))

    return {
        "ortalama_%": round(ort, 2),
        "min_%": round(min(oranlar), 2),
        "max_%": round(max(oranlar), 2),
        "std_%": round(std, 2),
        "deneme_sayisi": deneme_sayisi,
        "p_degeri": round(p_degeri, 4),
        "gecti": p_degeri >= alpha,
        "alpha": alpha,
    }


def tur_cig_analizi(
    hill_A: Matris4x4,
    lfsr_hex: str,
    maks_tur: int = 10,
    deneme_sayisi: int = 64,
) -> List[Dict[str, Any]]:
    """Tur sayısı 1..maks_tur için ham blok çığ etkisi eğrisini hesaplar."""
    sonuclar: List[Dict[str, Any]] = []
    for r in range(1, maks_tur + 1):
        motor = KMH128(hill_A, lfsr_hex, tur_sayisi=r)
        olcum = cig_etkisi_blok_testi(motor, deneme_sayisi=deneme_sayisi)
        sonuclar.append({
            "tur": r,
            "ortalama_%": olcum["ortalama_%"],
            "min_%": olcum["min_%"],
            "max_%": olcum["max_%"],
            "std_%": olcum["std_%"],
        })
    return sonuclar


def istatistiksel_testler(veri: bytes, alpha: float = 0.01) -> Dict[str, Any]:
    """
    NIST SP 800-22 tarzı p-değerli istatistiksel test paketi (α = 0.01):
    - Monobit (Frekans) Testi
    - Runs (Koşu) Testi
    - Byte Ki-Kare (χ²) Tekdüzelik Testi (df = 255)
    - Otokorelasyon Z-Testi (τ = 1..5)
    """
    bitler = bytelari_bitlere_cevir(veri)
    n = len(bitler)
    n_byte = len(veri)
    if n == 0:
        return {}

    birler = sum(bitler)
    sifirlar = n - birler
    pi = birler / n

    # 1. NIST Monobit (Frequency) Testi
    s_obs = abs(2 * birler - n) / math.sqrt(n)
    monobit_p = math.erfc(s_obs / math.sqrt(2.0))

    # 2. NIST Runs Testi
    run_sayisi = 1 + sum(1 for i in range(1, n) if bitler[i] != bitler[i - 1])
    beklenen_run = 2.0 * n * pi * (1.0 - pi) + 1.0
    if abs(pi - 0.5) >= (2.0 / math.sqrt(n)) or pi in (0.0, 1.0):
        runs_p = 0.0
    else:
        pay = abs(run_sayisi - 2.0 * n * pi * (1.0 - pi))
        payda = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
        runs_p = math.erfc(pay / payda)

    # 3. Byte Ki-Kare (χ²) Tekdüzelik Testi (df = 255)
    sayac = [0] * 256
    for b in veri:
        sayac[b] += 1
    beklenen_byte = n_byte / 256.0
    chi2_degeri = sum(((o - beklenen_byte) ** 2) / beklenen_byte for o in sayac)
    chi2_p = _gammaincc(255.0 / 2.0, chi2_degeri / 2.0)

    # 4. Otokorelasyon Testi (τ = 1..5, dairesel kaydırma + iki yönlü Z-testi p-değeri)
    isaretli = [1 if b == 0 else -1 for b in bitler]
    otokorelasyon: Dict[int, Dict[str, Any]] = {}
    for tau in range(1, 6):
        s_tau = sum(isaretli[i] * isaretli[(i + tau) % n] for i in range(n))
        c_tau = s_tau / n
        z_tau = abs(s_tau) / math.sqrt(n)
        p_tau = math.erfc(z_tau / math.sqrt(2.0))
        otokorelasyon[tau] = {
            "deger": round(c_tau, 4),
            "p_degeri": round(p_tau, 4),
            "gecti": p_tau >= alpha,
        }

    return {
        "alpha": alpha,
        "toplam_bit": n,
        "toplam_byte": n_byte,
        "bir_sayisi": birler,
        "sifir_sayisi": sifirlar,
        "bir_orani_%": round(pi * 100.0, 2),
        "monobit_p": round(monobit_p, 4),
        "monobit_gecti": monobit_p >= alpha,
        "run_sayisi": run_sayisi,
        "beklenen_run": round(beklenen_run, 1),
        "runs_p": round(runs_p, 4),
        "runs_gecti": runs_p >= alpha,
        "chi2_degeri": round(chi2_degeri, 2),
        "chi2_p": round(chi2_p, 4),
        "chi2_gecti": chi2_p >= alpha,
        "chi2_yeterli_orneklem": n_byte >= 1280,  # kural: kategori başına en az 5 beklenen gözlem
        "otokorelasyon": otokorelasyon,
    }


if __name__ == "__main__":
    ornek_lfsr = "A3F19C4E7B20D58614E9B3C2705A8D6F"
    motor = KMH128(VARSAYILAN_HILL_4X4, ornek_lfsr, tur_sayisi=10)

    # 1. Hızlı tablo motoru ile adım adım izli motorun bit-birebir eşitlik testi
    test_blok = secrets.token_bytes(16)
    c_hizli = motor.sifrele_blok(test_blok)
    c_izli, _ = motor.sifrele_blok_izli(test_blok)
    assert c_hizli == c_izli, "Hızlı şifreleme ile izli şifreleme uyuşmadı!"
    assert motor.coz_blok(c_hizli) == test_blok, "Hızlı çözme bloğu geri kurtaramadı!"

    # 2. Encrypt-then-MAC (HMAC-SHA256) doğrulama ve müdahale reddi testi
    mesaj = "Akdeniz Üniversitesi Matematik Bölümü — KMH-128 Testi"
    iv, ct, tag = motor.sifrele_cbc(mesaj.encode("utf-8"))
    assert motor.coz_cbc(ct, iv, tag).decode("utf-8") == mesaj

    bozuk_iv = bytearray(iv)
    bozuk_iv[0] ^= 0x01
    try:
        motor.coz_cbc(ct, bytes(bozuk_iv), tag)
        raise AssertionError("Bozuk IV reddedilmedi!")
    except ValueError:
        pass

    # 3. MDS kontrolü testi (AES MDS -> True, Birim Matris -> False)
    assert hill_matris_analiz_gf(VARSAYILAN_HILL_4X4)["mds"] is True
    birim = [[1 if r == c else 0 for c in range(4)] for r in range(4)]
    assert hill_matris_analiz_gf(birim)["mds"] is False

    # 4. Seyrek tohum testi (000...0001 -> sıfır yığılması olmamalı)
    seyrek_motor = KMH128(VARSAYILAN_HILL_4X4, "0" * 31 + "1", tur_sayisi=10)
    k1_sifir_sayisi = sum(1 for r in range(4) for c in range(4) if seyrek_motor.tur_anahtarlari[0][r][c] == 0)
    assert k1_sifir_sayisi < 6, f"Seyrek tohum koruması başarısız: {k1_sifir_sayisi} sıfır byte"

    # 5. Ham blok çığ etkisi (Tur=1 vs Tur=10)
    cig1 = cig_etkisi_blok_testi(KMH128(VARSAYILAN_HILL_4X4, ornek_lfsr, tur_sayisi=1), deneme_sayisi=64)
    cig10 = cig_etkisi_blok_testi(motor, deneme_sayisi=128)
    print("Tüm birim testleri : BAŞARILI")
    print(f"Ham Blok Çığ (R=1) : %{cig1['ortalama_%']} (Beklenen ~%12.5)")
    print(f"Ham Blok Çığ (R=10): %{cig10['ortalama_%']} (p={cig10['p_degeri']})")
