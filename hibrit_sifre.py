import math
import secrets
from typing import Any, Dict, List, Optional, Tuple

# =============================================================================
# 1. STANDART AES S-KUTUSU VE SABİT 4x4 HİLL MATRİSİ (MOD 256)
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

# Sabit 4x4 Hill Matrisi: det(A) = -35 ≡ 221 (mod 256), ebob(221, 256) = 1 -> mod 256'da tersinir
VARSAYILAN_HILL_4X4: Matris4x4 = [
    [2, 3, 1, 1],
    [1, 2, 3, 1],
    [1, 1, 2, 3],
    [3, 1, 1, 2],
]

_MASK_128 = (1 << 128) - 1

_DOGRULAMA_HATASI = (
    "Çözme başarısız: anahtar, IV veya şifreli veri hatalı."
)


# =============================================================================
# 2. 128-BIT İLKEL POLİNOMLU LFSR (DOĞRUDAN TOHUM, ISINMASIZ, S-KUTUSUZ)
# İlkel Polinom : p(x) = x^128 + x^29 + x^27 + x^2 + 1  (Periyot: 2^128 - 1)
# Geribesleme   : f = x_1 XOR x_3 XOR x_28 XOR x_30
# Anahtar Çıktı : k = B_1 (8 saat darbesinde dışarı çıkan byte)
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
        deger = int.from_bytes(ham_bytelar, "big")
        self.tohum_hex = temiz
        # Tek 128-bit tamsayı durum (bit 127 = x_1 en soldaki bit, bit 0 = x_128 en sağdaki bit)
        self.durum: int = deger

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

    def sonraki_byte_izli(self) -> Dict[str, Any]:
        """8 saat darbesi ile dışarı çıkan B_1 baytını doğrudan tur anahtarı olarak üretir."""
        onceki_durum = self.durum_hex()
        ham_byte = 0
        for _ in range(8):
            ham_byte = (ham_byte << 1) | self.sonraki_bit()

        sag_byte = self.durum & 0xFF
        anahtar_byte = ham_byte

        return {
            "onceki_durum": onceki_durum,
            "sonraki_durum": self.durum_hex(),
            "ham_bitler": f"{ham_byte:08b}",
            "ham_byte": ham_byte,
            "sag_byte": sag_byte,
            "anahtar_byte": anahtar_byte,
        }


# =============================================================================
# 3. MOD 256 ÜZERİNDE 4x4 MATRİS İŞLEMLERİ, DETERMINANT VE TERS MATRİS
# =============================================================================

def matris_carp_mod256(A: Matris4x4, B: Matris4x4) -> Matris4x4:
    """İki 4x4 matrisin mod 256 üzerinde standart çarpımı."""
    sonuc = [[0] * 4 for _ in range(4)]
    for i in range(4):
        a0, a1, a2, a3 = A[i]
        for j in range(4):
            sonuc[i][j] = (
                a0 * B[0][j] + a1 * B[1][j] + a2 * B[2][j] + a3 * B[3][j]
            ) & 0xFF
    return sonuc


def matris_xor(A: Matris4x4, B: Matris4x4) -> Matris4x4:
    return [[A[i][j] ^ B[i][j] for j in range(4)] for i in range(4)]


def matris_transpoz(S: Matris4x4) -> Matris4x4:
    return [[S[j][i] for j in range(4)] for i in range(4)]


def _det_int(M: List[List[int]]) -> int:
    """Küçük kare matrisler için tam sayı determinantı."""
    n = len(M)
    if n == 1:
        return M[0][0]
    if n == 2:
        return M[0][0] * M[1][1] - M[0][1] * M[1][0]
    toplam = 0
    for c in range(n):
        minor = [[M[r][j] for j in range(n) if j != c] for r in range(1, n)]
        toplam += ((-1) ** c) * M[0][c] * _det_int(minor)
    return toplam


def hill_matris_analiz_mod256(A: Matris4x4) -> Dict[str, Any]:
    """
    4x4 matrisin mod 256 üzerinde determinantını ve ek (kofaktör) matris yöntemiyle
    tersini hesaplar. Tersinirlik şartı: ebob(det(A), 256) = 1 (det(A) tek sayı).
    """
    temiz_A: Matris4x4 = [[A[r][c] & 0xFF for c in range(4)] for r in range(4)]
    det_tam = _det_int(temiz_A)
    det_mod = det_tam % 256

    if math.gcd(det_mod, 256) != 1:
        return {
            "tersinir": False,
            "det_tam": det_tam,
            "det_mod256": det_mod,
            "det_ters": None,
            "A_ters": None,
            "dogrulama": None,
        }

    det_ters = pow(det_mod, -1, 256)
    A_ters: Matris4x4 = [[0] * 4 for _ in range(4)]
    for r in range(4):
        for c in range(4):
            minor = [[temiz_A[i][j] for j in range(4) if j != c] for i in range(4) if i != r]
            kof = ((-1) ** (r + c)) * _det_int(minor)
            A_ters[c][r] = (kof * det_ters) & 0xFF

    dogrulama = matris_carp_mod256(temiz_A, A_ters)
    return {
        "tersinir": True,
        "det_tam": det_tam,
        "det_mod256": det_mod,
        "det_ters": det_ters,
        "A_ters": A_ters,
        "dogrulama": dogrulama,
    }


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
# 4. KMH-128 HİBRİT BLOK ŞİFRE MOTORU (CBC + MOD 256 SABİT HİLL MATRİSİ)
# =============================================================================

class KMH128:
    def __init__(self, hill_A: Optional[Matris4x4] = None, lfsr_hex: str = "", tur_sayisi: int = 10):
        if not (1 <= tur_sayisi <= 12):
            raise ValueError("Tur sayısı 1 ile 12 arasında olmalıdır.")

        secilen_A = VARSAYILAN_HILL_4X4 if hill_A is None else hill_A
        self.tur_sayisi = tur_sayisi
        self.A: Matris4x4 = [[secilen_A[r][c] & 0xFF for c in range(4)] for r in range(4)]
        self.hill_bilgi = hill_matris_analiz_mod256(self.A)
        if not self.hill_bilgi["tersinir"]:
            raise ValueError("Hill matrisi mod 256 üzerinde tersinir değil (ebob(det(A), 256) ≠ 1)!")
        self.A_ters: Matris4x4 = self.hill_bilgi["A_ters"]

        # 128-bit ilkel polinomlu LFSR (doğrudan B_1 çıktısı) ile tur_sayisi adet 4x4 anahtar üret
        self.lfsr = LFSR128(lfsr_hex)
        self.tur_anahtarlari: List[Matris4x4] = []
        self.anahtar_uretim_izi: List[List[Dict[str, Any]]] = []

        for _ in range(tur_sayisi):
            kayitlar = [self.lfsr.sonraki_byte_izli() for _ in range(16)]
            bytelar = bytes(k["anahtar_byte"] for k in kayitlar)
            self.tur_anahtarlari.append(blok_to_matris(bytelar))
            self.anahtar_uretim_izi.append(kayitlar)

        # Hızlı blok şifreleme / çözme için düzleştirilmiş anahtarlar ve matris satırları
        self._flat_keys: Tuple[Tuple[int, ...], ...] = tuple(
            tuple(self.tur_anahtarlari[t][r][c] for r in range(4) for c in range(4))
            for t in range(tur_sayisi)
        )
        self._a_rows: Tuple[Tuple[int, int, int, int], ...] = tuple(
            (self.A[r][0], self.A[r][1], self.A[r][2], self.A[r][3]) for r in range(4)
        )
        self._ai_rows: Tuple[Tuple[int, int, int, int], ...] = tuple(
            (self.A_ters[r][0], self.A_ters[r][1], self.A_ters[r][2], self.A_ters[r][3]) for r in range(4)
        )

    def sifrele_blok(self, blok: bytes) -> bytes:
        """Hızlı 128-bit blok şifreleme (izli sürümle bit-birebir aynı)."""
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15 = blok
        sbox = AES_SBOX
        a00, a01, a02, a03 = self._a_rows[0]
        a10, a11, a12, a13 = self._a_rows[1]
        a20, a21, a22, a23 = self._a_rows[2]
        a30, a31, a32, a33 = self._a_rows[3]

        for kt in self._flat_keys:
            # Sütun 0 -> Transpoz sonrası Satır 0 (0..3)
            s0, s1, s2, s3 = sbox[b0 ^ kt[0]], sbox[b4 ^ kt[4]], sbox[b8 ^ kt[8]], sbox[b12 ^ kt[12]]
            n0 = (a00 * s0 + a01 * s1 + a02 * s2 + a03 * s3) & 0xFF
            n1 = (a10 * s0 + a11 * s1 + a12 * s2 + a13 * s3) & 0xFF
            n2 = (a20 * s0 + a21 * s1 + a22 * s2 + a23 * s3) & 0xFF
            n3 = (a30 * s0 + a31 * s1 + a32 * s2 + a33 * s3) & 0xFF

            # Sütun 1 -> Transpoz sonrası Satır 1 (4..7)
            s0, s1, s2, s3 = sbox[b1 ^ kt[1]], sbox[b5 ^ kt[5]], sbox[b9 ^ kt[9]], sbox[b13 ^ kt[13]]
            n4 = (a00 * s0 + a01 * s1 + a02 * s2 + a03 * s3) & 0xFF
            n5 = (a10 * s0 + a11 * s1 + a12 * s2 + a13 * s3) & 0xFF
            n6 = (a20 * s0 + a21 * s1 + a22 * s2 + a23 * s3) & 0xFF
            n7 = (a30 * s0 + a31 * s1 + a32 * s2 + a33 * s3) & 0xFF

            # Sütun 2 -> Transpoz sonrası Satır 2 (8..11)
            s0, s1, s2, s3 = sbox[b2 ^ kt[2]], sbox[b6 ^ kt[6]], sbox[b10 ^ kt[10]], sbox[b14 ^ kt[14]]
            n8 = (a00 * s0 + a01 * s1 + a02 * s2 + a03 * s3) & 0xFF
            n9 = (a10 * s0 + a11 * s1 + a12 * s2 + a13 * s3) & 0xFF
            n10 = (a20 * s0 + a21 * s1 + a22 * s2 + a23 * s3) & 0xFF
            n11 = (a30 * s0 + a31 * s1 + a32 * s2 + a33 * s3) & 0xFF

            # Sütun 3 -> Transpoz sonrası Satır 3 (12..15)
            s0, s1, s2, s3 = sbox[b3 ^ kt[3]], sbox[b7 ^ kt[7]], sbox[b11 ^ kt[11]], sbox[b15 ^ kt[15]]
            n12 = (a00 * s0 + a01 * s1 + a02 * s2 + a03 * s3) & 0xFF
            n13 = (a10 * s0 + a11 * s1 + a12 * s2 + a13 * s3) & 0xFF
            n14 = (a20 * s0 + a21 * s1 + a22 * s2 + a23 * s3) & 0xFF
            n15 = (a30 * s0 + a31 * s1 + a32 * s2 + a33 * s3) & 0xFF

            b0, b1, b2, b3, b4, b5, b6, b7 = n0, n1, n2, n3, n4, n5, n6, n7
            b8, b9, b10, b11, b12, b13, b14, b15 = n8, n9, n10, n11, n12, n13, n14, n15

        return bytes((
            b0, b1, b2, b3, b4, b5, b6, b7,
            b8, b9, b10, b11, b12, b13, b14, b15,
        ))

    def coz_blok(self, blok: bytes) -> bytes:
        """Hızlı 128-bit blok çözme (izli sürümle bit-birebir aynı)."""
        b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15 = blok

        d00, d01, d02, d03 = self._ai_rows[0]
        d10, d11, d12, d13 = self._ai_rows[1]
        d20, d21, d22, d23 = self._ai_rows[2]
        d30, d31, d32, d33 = self._ai_rows[3]
        inv_s = INV_SBOX

        for kt in reversed(self._flat_keys):
            # Satır 0 -> Transpoz sonrası Sütun 0 -> Çıktı Sütun 0 (0, 4, 8, 12)
            n0 = inv_s[(d00 * b0 + d01 * b1 + d02 * b2 + d03 * b3) & 0xFF] ^ kt[0]
            n4 = inv_s[(d10 * b0 + d11 * b1 + d12 * b2 + d13 * b3) & 0xFF] ^ kt[4]
            n8 = inv_s[(d20 * b0 + d21 * b1 + d22 * b2 + d23 * b3) & 0xFF] ^ kt[8]
            n12 = inv_s[(d30 * b0 + d31 * b1 + d32 * b2 + d33 * b3) & 0xFF] ^ kt[12]

            # Satır 1 -> Çıktı Sütun 1 (1, 5, 9, 13)
            n1 = inv_s[(d00 * b4 + d01 * b5 + d02 * b6 + d03 * b7) & 0xFF] ^ kt[1]
            n5 = inv_s[(d10 * b4 + d11 * b5 + d12 * b6 + d13 * b7) & 0xFF] ^ kt[5]
            n9 = inv_s[(d20 * b4 + d21 * b5 + d22 * b6 + d23 * b7) & 0xFF] ^ kt[9]
            n13 = inv_s[(d30 * b4 + d31 * b5 + d32 * b6 + d33 * b7) & 0xFF] ^ kt[13]

            # Satır 2 -> Çıktı Sütun 2 (2, 6, 10, 14)
            n2 = inv_s[(d00 * b8 + d01 * b9 + d02 * b10 + d03 * b11) & 0xFF] ^ kt[2]
            n6 = inv_s[(d10 * b8 + d11 * b9 + d12 * b10 + d13 * b11) & 0xFF] ^ kt[6]
            n10 = inv_s[(d20 * b8 + d21 * b9 + d22 * b10 + d23 * b11) & 0xFF] ^ kt[10]
            n14 = inv_s[(d30 * b8 + d31 * b9 + d32 * b10 + d33 * b11) & 0xFF] ^ kt[14]

            # Satır 3 -> Çıktı Sütun 3 (3, 7, 11, 15)
            n3 = inv_s[(d00 * b12 + d01 * b13 + d02 * b14 + d03 * b15) & 0xFF] ^ kt[3]
            n7 = inv_s[(d10 * b12 + d11 * b13 + d12 * b14 + d13 * b15) & 0xFF] ^ kt[7]
            n11 = inv_s[(d20 * b12 + d21 * b13 + d22 * b14 + d23 * b15) & 0xFF] ^ kt[11]
            n15 = inv_s[(d30 * b12 + d31 * b13 + d32 * b14 + d33 * b15) & 0xFF] ^ kt[15]

            b0, b1, b2, b3, b4, b5, b6, b7 = n0, n1, n2, n3, n4, n5, n6, n7
            b8, b9, b10, b11, b12, b13, b14, b15 = n8, n9, n10, n11, n12, n13, n14, n15

        return bytes((
            b0, b1, b2, b3, b4, b5, b6, b7,
            b8, b9, b10, b11, b12, b13, b14, b15,
        ))

    def sifrele_cbc_ham(self, veri: bytes, iv: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """128-bit CBC şifreleme (PKCS#7 tamamlamalı)."""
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

    def sifrele_cbc(self, veri: bytes, iv: Optional[bytes] = None) -> Tuple[bytes, bytes]:
        """
        128-bit CBC şifreleme.
        Dönüş: (iv_16B, sifreli_veri)
        """
        return self.sifrele_cbc_ham(veri, iv=iv)

    def coz_cbc(self, sifreli: bytes, iv: bytes) -> bytes:
        """128-bit CBC çözme ve PKCS#7 tamamlama kaldırma."""
        if len(iv) != 16 or not sifreli or len(sifreli) % 16 != 0:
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
            s_hill_ham = matris_carp_mod256(self.A, s_sbox)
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
        return matris_to_blok(S), {
            "giris": giris,
            "turlar": turlar,
            "cikti": S,
        }

    def coz_blok_izli(self, blok: bytes) -> Tuple[bytes, Dict[str, Any]]:
        S = blok_to_matris(blok)
        giris = S
        turlar: List[Dict[str, Any]] = []
        for t in range(self.tur_sayisi - 1, -1, -1):
            s_giris = S
            s_trans = matris_transpoz(s_giris)
            s_hill_ters = matris_carp_mod256(self.A_ters, s_trans)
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
            "turlar": turlar,
            "cikti": S,
        }

    def tam_iz_olustur(self, veri: bytes, iv: Optional[bytes] = None) -> Dict[str, Any]:
        """CBC kipiyle tüm 128-bit blokların şifreleme ve çözme izini uçtan uca üretir."""
        tam = tamamlama_ekle(veri)
        eklenen = tam[-1]
        if iv is None:
            iv = bytes(range(0x10, 0x20))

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
# 5. İSTATİSTİKSEL TESTLER (p-DEĞERLERİ & HAM BLOK ÇIĞ ETKİSİ)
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
    Doğrudan ham 128-bit blok şifre fonksiyonu (sifrele_blok) üzerinde
    çoklu rastgele 1-bit çevirme denemelerinin ortalama çığ etkisini ölçer.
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


def istatistiksel_testler(veri: bytes, alpha: float = 0.01) -> Dict[str, Any]:
    """
    İstatistiksel rastgelelik test paketi (α = 0.01):
    - Dengelilik (Monobit) Testi
    - Run (Koşu) Sayısı Testi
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

    s_obs = abs(2 * birler - n) / math.sqrt(n)
    monobit_p = math.erfc(s_obs / math.sqrt(2.0))

    run_sayisi = 1 + sum(1 for i in range(1, n) if bitler[i] != bitler[i - 1])
    beklenen_run = 2.0 * n * pi * (1.0 - pi) + 1.0
    if abs(pi - 0.5) >= (2.0 / math.sqrt(n)) or pi in (0.0, 1.0):
        runs_p = 0.0
    else:
        pay = abs(run_sayisi - 2.0 * n * pi * (1.0 - pi))
        payda = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
        runs_p = math.erfc(pay / payda)

    sayac = [0] * 256
    for b in veri:
        sayac[b] += 1
    beklenen_byte = n_byte / 256.0
    chi2_degeri = sum(((o - beklenen_byte) ** 2) / beklenen_byte for o in sayac)
    chi2_p = _gammaincc(255.0 / 2.0, chi2_degeri / 2.0)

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
        "chi2_yeterli_orneklem": n_byte >= 1280,
        "otokorelasyon": otokorelasyon,
    }


if __name__ == "__main__":
    ornek_lfsr = "A3F19C4E7B20D58614E9B3C2705A8D6F"
    motor = KMH128(VARSAYILAN_HILL_4X4, ornek_lfsr, tur_sayisi=10)

    test_blok = secrets.token_bytes(16)
    c_hizli = motor.sifrele_blok(test_blok)
    c_izli, _ = motor.sifrele_blok_izli(test_blok)
    assert c_hizli == c_izli, "Hızlı şifreleme ile izli şifreleme uyuşmadı!"
    assert motor.coz_blok(c_hizli) == test_blok, "Hızlı çözme bloğu geri kurtaramadı!"

    mesaj = "Akdeniz Üniversitesi Matematik Bölümü — KMH-128 Testi"
    iv, ct = motor.sifrele_cbc(mesaj.encode("utf-8"))
    assert motor.coz_cbc(ct, iv).decode("utf-8") == mesaj

    assert hill_matris_analiz_mod256(VARSAYILAN_HILL_4X4)["tersinir"] is True
    cig10 = cig_etkisi_blok_testi(motor, deneme_sayisi=128)
    print("Tüm birim testleri : BAŞARILI")
    print(f"Ham Blok Çığ (R=10): %{cig10['ortalama_%']} (p={cig10['p_degeri']})")
