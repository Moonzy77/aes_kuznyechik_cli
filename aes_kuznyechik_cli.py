import os
import random


#вспомогательные функции
def bytes_to_int(b):
    return int.from_bytes(b, 'big')

def int_to_bytes(x, length):
    return x.to_bytes(length, 'big')

def xor_bytes(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

def pad_pkcs7(data, block_size=16):
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)

def unpad_pkcs7_strict(data, block_size=16):
    if not data or (len(data) % block_size != 0):
        raise ValueError("Некорректная длина данных для PKCS#7.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size:
        raise ValueError("Некорректный PKCS#7 (значение padding).")
    if data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Некорректный PKCS#7 (байты padding).")
    return data[:-pad_len]

def increment_counter(counter, block_size=16):
    c = bytes_to_int(counter)
    c = (c + 1) & ((1 << (8 * block_size)) - 1)
    return int_to_bytes(c, block_size)

def print_header():
    print("\n" + "=" * 60)
    print("   ПРАКТИЧЕСКАЯ РАБОТА №3: СОВРЕМЕННЫЕ СИММЕТРИЧНЫЕ ШИФРЫ")
    print("=" * 60)

def print_section(title):
    print("\n" + "-" * 60)
    print(f"   {title}")
    print("-" * 60)

def enter():
    input("\nНажмите Enter для продолжения...")

def get_output_filename(infile, operation):
    if '.' in infile:
        base, ext = infile.rsplit('.', 1)
    else:
        base, ext = infile, ''

    if operation == 'encrypt':
        new_base = base + '_encrypted'
    else:
        new_base = base[:-10] + '_decrypted' if base.endswith('_encrypted') else base + '_decrypted'

    return f"{new_base}.{ext}" if ext else new_base

def is_hex_string(s):
    if len(s) == 0:
        return False
    try:
        bytes.fromhex(s)
        return True
    except ValueError:
        return False

def normalize_key_bytes(b, required_bytes):
    if len(b) < required_bytes:
        b = b.ljust(required_bytes, b'\0')
    elif len(b) > required_bytes:
        b = b[:required_bytes]
    return b

#ввод ключа/IV/CTR0
def input_key(cipher_name, required_bytes):
    print_section(f"ВВОД КЛЮЧА ({cipher_name})")
    print(f"Требуемая длина ключа: {required_bytes} байт")
    print("1. Ввести как строку (UTF-8)")
    print("2. Ввести как HEX")
    print("3. Выход")

    while True:
        mode = input("\nВаш выбор: ").strip()

        if mode == '3':
            return None
        if mode not in ('1', '2'):
            print("Неверный ввод. Выберите 1, 2 или 3.")
            continue

        if mode == '1':
            s = input("Введите ключ (строка): ")
            if not s:
                print("Ключ не может быть пустым.")
                continue
            key = normalize_key_bytes(s.encode('utf-8'), required_bytes)
            print(f"Ключ (hex): {key.hex()}")
            return key

        s = input("Введите ключ (HEX): ").strip().replace(" ", "")
        if not s:
            print("HEX-ключ не может быть пустым.")
            continue
        if len(s) % 2 != 0:
            print("HEX-строка должна иметь чётную длину.")
            continue
        if not is_hex_string(s):
            print("Некорректный HEX.")
            continue
        key = normalize_key_bytes(bytes.fromhex(s), required_bytes)
        print(f"Ключ (hex): {key.hex()}")
        return key

def input_iv_ctr(kind, required_bytes=16):
    """
    kind: 'IV' или 'CTR'
    """
    if kind == 'IV':
        print_section("ВЕКТОР ИНИЦИАЛИЗАЦИИ (IV)")
        print(f"Требуется IV длиной {required_bytes} байт.")
    else:
        print_section("НАЧАЛЬНОЕ ЗНАЧЕНИЕ СЧЁТЧИКА")
        print(f"Требуется счётчик длиной {required_bytes} байт.")

    print("1. Ввести как строку (UTF-8)")
    print("2. Ввести как HEX")
    print("3. Сгенерировать случайно (random)")
    print("4. Выход")

    while True:
        choice = input("\nВаш выбор: ").strip()

        if choice == '4':
            return None

        if choice == '1':
            s = input("Введите строку: ")
            v = normalize_key_bytes(s.encode('utf-8'), required_bytes)
            print(f"Значение (hex): {v.hex()}")
            return v

        if choice == '2':
            s = input("Введите HEX: ").strip().replace(" ", "")
            if len(s) % 2 != 0:
                print("HEX-строка должна иметь чётную длину.")
                continue
            if not is_hex_string(s):
                print("Некорректный HEX.")
                continue
            v = normalize_key_bytes(bytes.fromhex(s), required_bytes)
            print(f"Значение (hex): {v.hex()}")
            return v

        if choice == '3':
            v = bytes(random.getrandbits(8) for _ in range(required_bytes))
            print(f"Сгенерировано (hex): {v.hex()}")
            return v

        print("Неверный ввод. Выберите 1, 2, 3 или 4.")


#поле галуа
class GF256:
    def __init__(self, poly):
        self.poly = poly

    def mul(self, a, b):
        res = 0
        a &= 0xFF
        b &= 0xFF
        while b:
            if b & 1:
                res ^= a
            a <<= 1
            if a & 0x100:
                a ^= self.poly
            b >>= 1
        return res & 0xFF

    def pow(self, a, e):
        a &= 0xFF
        res = 1
        while e > 0:
            if e & 1:
                res = self.mul(res, a)
            a = self.mul(a, a)
            e >>= 1
        return res & 0xFF

    def inv(self, a):
        a &= 0xFF
        if a == 0:
            raise ValueError("0 не имеет обратного в GF(2^8).")
        return self.pow(a, 254)


#AES
AES_BLOCK = 16
AES_GF = GF256(0x11B)

AES_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
]
AES_INV_SBOX = [0] * 256
for i, v in enumerate(AES_SBOX):
    AES_INV_SBOX[v] = i

def aes_add_round_key(state, key):
    for i in range(16):
        state[i] ^= key[i]

def aes_sub_bytes(state):
    for i in range(16):
        state[i] = AES_SBOX[state[i]]

def aes_inv_sub_bytes(state):
    for i in range(16):
        state[i] = AES_INV_SBOX[state[i]]

def aes_shift_rows(state):
    s = state[:]
    state[0]  = s[0];  state[4]  = s[4];  state[8]  = s[8];  state[12] = s[12]
    state[1]  = s[5];  state[5]  = s[9];  state[9]  = s[13]; state[13] = s[1]
    state[2]  = s[10]; state[6]  = s[14]; state[10] = s[2];  state[14] = s[6]
    state[3]  = s[15]; state[7]  = s[3];  state[11] = s[7];  state[15] = s[11]

def aes_inv_shift_rows(state):
    s = state[:]
    state[0]  = s[0];  state[4]  = s[4];  state[8]  = s[8];  state[12] = s[12]
    state[1]  = s[13]; state[5]  = s[1];  state[9]  = s[5];  state[13] = s[9]
    state[2]  = s[10]; state[6]  = s[14]; state[10] = s[2];  state[14] = s[6]
    state[3]  = s[7];  state[7]  = s[11]; state[11] = s[15]; state[15] = s[3]

def aes_mix_columns(state):
    for col in range(4):
        a0 = state[col*4 + 0]
        a1 = state[col*4 + 1]
        a2 = state[col*4 + 2]
        a3 = state[col*4 + 3]
        state[col*4 + 0] = AES_GF.mul(a0,2) ^ AES_GF.mul(a1,3) ^ a2 ^ a3
        state[col*4 + 1] = a0 ^ AES_GF.mul(a1,2) ^ AES_GF.mul(a2,3) ^ a3
        state[col*4 + 2] = a0 ^ a1 ^ AES_GF.mul(a2,2) ^ AES_GF.mul(a3,3)
        state[col*4 + 3] = AES_GF.mul(a0,3) ^ a1 ^ a2 ^ AES_GF.mul(a3,2)

def aes_inv_mix_columns(state):
    for col in range(4):
        a0 = state[col*4 + 0]
        a1 = state[col*4 + 1]
        a2 = state[col*4 + 2]
        a3 = state[col*4 + 3]
        state[col*4 + 0] = AES_GF.mul(a0,14) ^ AES_GF.mul(a1,11) ^ AES_GF.mul(a2,13) ^ AES_GF.mul(a3,9)
        state[col*4 + 1] = AES_GF.mul(a0,9)  ^ AES_GF.mul(a1,14) ^ AES_GF.mul(a2,11) ^ AES_GF.mul(a3,13)
        state[col*4 + 2] = AES_GF.mul(a0,13) ^ AES_GF.mul(a1,9)  ^ AES_GF.mul(a2,14) ^ AES_GF.mul(a3,11)
        state[col*4 + 3] = AES_GF.mul(a0,11) ^ AES_GF.mul(a1,13) ^ AES_GF.mul(a2,9)  ^ AES_GF.mul(a3,14)

def aes_key_expansion(key):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES: ключ должен быть 16/24/32 байта (128/192/256 бит).")

    Nk = len(key) // 4
    Nr = {4: 10, 6: 12, 8: 14}[Nk]
    Nb = 4

    rcon = [0x00,
            0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36,
            0x6C,0xD8,0xAB,0x4D,0x9A]

    def rot_word(w):
        return ((w << 8) & 0xffffffff) | (w >> 24)

    def sub_word(w):
        return (AES_SBOX[(w >> 24) & 0xff] << 24) | \
               (AES_SBOX[(w >> 16) & 0xff] << 16) | \
               (AES_SBOX[(w >> 8) & 0xff] << 8) | \
               AES_SBOX[w & 0xff]

    w = [int.from_bytes(key[4*i:4*i+4], 'big') for i in range(Nk)]
    total_words = Nb * (Nr + 1)

    for i in range(Nk, total_words):
        temp = w[i - 1]
        if i % Nk == 0:
            temp = sub_word(rot_word(temp)) ^ (rcon[i // Nk] << 24)
        elif Nk == 8 and (i % Nk) == 4:
            temp = sub_word(temp)
        w.append(w[i - Nk] ^ temp)

    round_keys = []
    for r in range(Nr + 1):
        rk = (w[4*r] << 96) | (w[4*r+1] << 64) | (w[4*r+2] << 32) | w[4*r+3]
        round_keys.append(rk.to_bytes(16, 'big'))
    return round_keys, Nr

def aes_encrypt_block(block, round_keys, Nr):
    if len(block) != 16:
        raise ValueError("AES: блок должен быть 16 байт.")
    state = bytearray(block)

    aes_add_round_key(state, round_keys[0])

    for r in range(1, Nr):
        aes_sub_bytes(state)
        aes_shift_rows(state)
        aes_mix_columns(state)
        aes_add_round_key(state, round_keys[r])

    aes_sub_bytes(state)
    aes_shift_rows(state)
    aes_add_round_key(state, round_keys[Nr])

    return bytes(state)

def aes_decrypt_block(block, round_keys, Nr):
    if len(block) != 16:
        raise ValueError("AES: блок должен быть 16 байт.")
    state = bytearray(block)

    aes_add_round_key(state, round_keys[Nr])
    aes_inv_shift_rows(state)
    aes_inv_sub_bytes(state)

    for r in range(Nr - 1, 0, -1):
        aes_add_round_key(state, round_keys[r])
        aes_inv_mix_columns(state)
        aes_inv_shift_rows(state)
        aes_inv_sub_bytes(state)

    aes_add_round_key(state, round_keys[0])
    return bytes(state)


#Кузнечик
KUZ_BLOCK = 16
KUZ_GF = GF256(0x1C3)

KUZ_SBOX = [
    0xFC,0xEE,0xDD,0x11,0xCF,0x6E,0x31,0x16,0xFB,0xC4,0xFA,0xDA,0x23,0xC5,0x04,0x4D,
    0xE9,0x77,0xF0,0xDB,0x93,0x2E,0x99,0xBA,0x17,0x36,0xF1,0xBB,0x14,0xCD,0x5F,0xC1,
    0xF9,0x18,0x65,0x5A,0xE2,0x5C,0xEF,0x21,0x81,0x1C,0x3C,0x42,0x8B,0x01,0x8E,0x4F,
    0x05,0x84,0x02,0xAE,0xE3,0x6A,0x8F,0xA0,0x06,0x0B,0xED,0x98,0x7F,0xD4,0xD3,0x1F,
    0xEB,0x34,0x2C,0x51,0xEA,0xC8,0x48,0xAB,0xF2,0x2A,0x68,0xA2,0xFD,0x3A,0xCE,0xCC,
    0xB5,0x70,0x0E,0x56,0x08,0x0C,0x76,0x12,0xBF,0x72,0x13,0x47,0x9C,0xB7,0x5D,0x87,
    0x15,0xA1,0x96,0x29,0x10,0x7B,0x9A,0xC7,0xF3,0x91,0x78,0x6F,0x9D,0x9E,0xB2,0xB1,
    0x32,0x75,0x19,0x3D,0xFF,0x35,0x8A,0x7E,0x6D,0x54,0xC6,0x80,0xC3,0xBD,0x0D,0x57,
    0xDF,0xF5,0x24,0xA9,0x3E,0xA8,0x43,0xC9,0xD7,0x79,0xD6,0xF6,0x7C,0x22,0xB9,0x03,
    0xE0,0x0F,0xEC,0xDE,0x7A,0x94,0xB0,0xBC,0xDC,0xE8,0x28,0x50,0x4E,0x33,0x0A,0x4A,
    0xA7,0x97,0x60,0x73,0x1E,0x00,0x62,0x44,0x1A,0xB8,0x38,0x82,0x64,0x9F,0x26,0x41,
    0xAD,0x45,0x46,0x92,0x27,0x5E,0x55,0x2F,0x8C,0xA3,0xA5,0x7D,0x69,0xD5,0x95,0x3B,
    0x07,0x58,0xB3,0x40,0x86,0xAC,0x1D,0xF7,0x30,0x37,0x6B,0xE4,0x88,0xD9,0xE7,0x89,
    0xE1,0x1B,0x83,0x49,0x4C,0x3F,0xF8,0xFE,0x8D,0x53,0xAA,0x90,0xCA,0xD8,0x85,0x61,
    0x20,0x71,0x67,0xA4,0x2D,0x2B,0x09,0x5B,0xCB,0x9B,0x25,0xD0,0xBE,0xE5,0x6C,0x52,
    0x59,0xA6,0x74,0xD2,0xE6,0xF4,0xB4,0xC0,0xD1,0x66,0xAF,0xC2,0x39,0x4B,0x63,0xB6
]
KUZ_INV_SBOX = [0] * 256
for i, v in enumerate(KUZ_SBOX):
    KUZ_INV_SBOX[v] = i

KUZ_LVEC = [0x94,0x20,0x85,0x10,0xC2,0xC0,0x01,0xFB,0x01,0xC0,0xC2,0x10,0x85,0x20,0x94,0x01]
KUZ_L15_INV = KUZ_GF.inv(KUZ_LVEC[15])

def kuz_S(data):
    return bytes(KUZ_SBOX[b] for b in data)

def kuz_S_inv(data):
    return bytes(KUZ_INV_SBOX[b] for b in data)

def kuz_R(data):
    a = list(data)
    z = 0
    for i in range(16):
        z ^= KUZ_GF.mul(a[i], KUZ_LVEC[i])
    return bytes([z] + a[:15])

def kuz_R_inv(data):
    b = list(data)  # [z,a0..a14]
    z = b[0]
    t = z
    for i in range(15):
        t ^= KUZ_GF.mul(b[i+1], KUZ_LVEC[i])
    a15 = KUZ_GF.mul(t, KUZ_L15_INV)
    return bytes(b[1:] + [a15])

def kuz_L(data):
    x = data
    for _ in range(16):
        x = kuz_R(x)
    return x

def kuz_L_inv(data):
    x = data
    for _ in range(16):
        x = kuz_R_inv(x)
    return x

def kuz_constants_C():
    out = []
    for i in range(1, 33):
        v = bytes([0]*15 + [i])
        out.append(kuz_L(v))
    return out

def kuz_F(k1, k2, c):
    t = xor_bytes(k1, c)
    t = kuz_S(t)
    t = kuz_L(t)
    t = xor_bytes(t, k2)
    return t, k1

def kuz_key_expansion(key):
    if len(key) != 32:
        raise ValueError("Кузнечик: ключ должен быть 32 байта (256 бит).")
    k1 = key[:16]
    k2 = key[16:]
    C = kuz_constants_C()
    keys = [k1, k2]
    for j in range(4):
        for i in range(8):
            k1, k2 = kuz_F(k1, k2, C[j*8 + i])
        keys.append(k1)
        keys.append(k2)
    return keys[:10]

def kuz_encrypt_block(block, round_keys):
    if len(block) != 16:
        raise ValueError("Кузнечик: блок должен быть 16 байт.")
    x = block
    for i in range(9):
        x = xor_bytes(x, round_keys[i])
        x = kuz_S(x)
        x = kuz_L(x)
    x = xor_bytes(x, round_keys[9])
    return x

def kuz_decrypt_block(block, round_keys):
    if len(block) != 16:
        raise ValueError("Кузнечик: блок должен быть 16 байт.")
    x = xor_bytes(block, round_keys[9])
    for i in range(8, -1, -1):
        x = kuz_L_inv(x)
        x = kuz_S_inv(x)
        x = xor_bytes(x, round_keys[i])
    return x


#режимы
def encrypt_ecb(data, encrypt_block, block_size):
    padded = pad_pkcs7(data, block_size)
    out = bytearray()
    for i in range(0, len(padded), block_size):
        out.extend(encrypt_block(padded[i:i+block_size]))
    return bytes(out)

def decrypt_ecb(data, decrypt_block, block_size):
    if len(data) % block_size != 0:
        raise ValueError("ECB: длина шифртекста не кратна блоку.")
    out = bytearray()
    for i in range(0, len(data), block_size):
        out.extend(decrypt_block(data[i:i+block_size]))
    return unpad_pkcs7_strict(bytes(out), block_size)

def encrypt_cbc(data, encrypt_block, iv, block_size):
    if len(iv) != block_size:
        raise ValueError("CBC: IV должен быть 16 байт.")
    padded = pad_pkcs7(data, block_size)
    out = bytearray()
    prev = iv
    for i in range(0, len(padded), block_size):
        blk = padded[i:i+block_size]
        x = xor_bytes(blk, prev)
        c = encrypt_block(x)
        out.extend(c)
        prev = c
    return bytes(out)

def decrypt_cbc(data, decrypt_block, iv, block_size):
    if len(iv) != block_size:
        raise ValueError("CBC: IV должен быть 16 байт.")
    if len(data) % block_size != 0:
        raise ValueError("CBC: длина шифртекста не кратна блоку.")
    out = bytearray()
    prev = iv
    for i in range(0, len(data), block_size):
        cblk = data[i:i+block_size]
        pblk = xor_bytes(decrypt_block(cblk), prev)
        out.extend(pblk)
        prev = cblk
    return unpad_pkcs7_strict(bytes(out), block_size)

def crypt_ctr(data, encrypt_block, counter, block_size):
    if len(counter) != block_size:
        raise ValueError("CTR: счётчик должен быть 16 байт.")
    out = bytearray()
    ctr = counter
    for i in range(0, len(data), block_size):
        chunk = data[i:i+block_size]
        ks = encrypt_block(ctr)
        out.extend(xor_bytes(chunk, ks[:len(chunk)]))
        ctr = increment_counter(ctr, block_size)
    return bytes(out)

def encrypt_cfb(data, encrypt_block, iv, block_size):
    if len(iv) != block_size:
        raise ValueError("CFB: IV должен быть 16 байт.")
    out = bytearray()
    reg = iv
    for i in range(0, len(data), block_size):
        chunk = data[i:i+block_size]
        ks = encrypt_block(reg)
        cchunk = xor_bytes(chunk, ks[:len(chunk)])
        out.extend(cchunk)
        # для CFB-128 регистр становится текущим шифртекстом (полным блоком),
        # а если последний кусок короче — добиваем регистр по правилу сдвига
        if len(cchunk) == block_size:
            reg = cchunk
        else:
            reg = reg[len(cchunk):] + cchunk
    return bytes(out)

def decrypt_cfb(data, encrypt_block, iv, block_size):
    if len(iv) != block_size:
        raise ValueError("CFB: IV должен быть 16 байт.")
    out = bytearray()
    reg = iv
    for i in range(0, len(data), block_size):
        cchunk = data[i:i+block_size]
        ks = encrypt_block(reg)
        pchunk = xor_bytes(cchunk, ks[:len(cchunk)])
        out.extend(pchunk)
        if len(cchunk) == block_size:
            reg = cchunk
        else:
            reg = reg[len(cchunk):] + cchunk
    return bytes(out)

def crypt_ofb(data, encrypt_block, iv, block_size):
    if len(iv) != block_size:
        raise ValueError("OFB: IV должен быть 16 байт.")
    out = bytearray()
    reg = iv
    for i in range(0, len(data), block_size):
        reg = encrypt_block(reg)
        chunk = data[i:i+block_size]
        out.extend(xor_bytes(chunk, reg[:len(chunk)]))
    return bytes(out)


#меню
def select_mode():
    print_section("ВЫБОР РЕЖИМА РАБОТЫ")
    print("1. ECB (Electronic Codebook)")
    print("2. CBC (Cipher Block Chaining)")
    print("3. CFB (Cipher Feedback, CFB-128)")
    print("4. OFB (Output Feedback)")
    print("5. CTR (Counter)")
    print("6. Выход")
    while True:
        c = input("\nВаш выбор: ").strip()
        if c in ('1', '2', '3', '4', '5', '6'):
            return c
        print("Неверный ввод. Выберите 1..6.")

def select_operation():
    print_section("ВЫБОР ОПЕРАЦИИ")
    print("1. Зашифровать файл")
    print("2. Расшифровать файл")
    print("3. Выход")
    while True:
        c = input("\nВаш выбор: ").strip()
        if c in ('1', '2', '3'):
            return c
        print("Неверный ввод. Выберите 1, 2 или 3.")

def process_file(filename, operation_choice, mode,
                 encrypt_block, decrypt_block, block_size,
                 iv=None, ctr=None):
    try:
        if not os.path.exists(filename):
            print(f"Файл '{filename}' не найден.")
            return False

        with open(filename, 'rb') as f:
            data = f.read()

        op = 'encrypt' if operation_choice == '1' else 'decrypt'

        if op == 'encrypt':
            if mode == '1':
                result = encrypt_ecb(data, encrypt_block, block_size)
            elif mode == '2':
                if iv is None:
                    raise ValueError("CBC: нужен IV.")
                result = encrypt_cbc(data, encrypt_block, iv, block_size)
            elif mode == '3':
                if iv is None:
                    raise ValueError("CFB: нужен IV.")
                result = encrypt_cfb(data, encrypt_block, iv, block_size)
            elif mode == '4':
                if iv is None:
                    raise ValueError("OFB: нужен IV.")
                result = crypt_ofb(data, encrypt_block, iv, block_size)
            elif mode == '5':
                if ctr is None:
                    raise ValueError("CTR: нужен счётчик.")
                result = crypt_ctr(data, encrypt_block, ctr, block_size)
            else:
                raise ValueError("Неизвестный режим.")
        else:
            if mode == '1':
                result = decrypt_ecb(data, decrypt_block, block_size)
            elif mode == '2':
                if iv is None:
                    raise ValueError("CBC: нужен IV.")
                result = decrypt_cbc(data, decrypt_block, iv, block_size)
            elif mode == '3':
                if iv is None:
                    raise ValueError("CFB: нужен IV.")
                result = decrypt_cfb(data, encrypt_block, iv, block_size)
            elif mode == '4':
                if iv is None:
                    raise ValueError("OFB: нужен IV.")
                result = crypt_ofb(data, encrypt_block, iv, block_size)
            elif mode == '5':
                if ctr is None:
                    raise ValueError("CTR: нужен счётчик.")
                result = crypt_ctr(data, encrypt_block, ctr, block_size)
            else:
                raise ValueError("Неизвестный режим.")

        outfile = get_output_filename(filename, op)
        with open(outfile, 'wb') as f:
            f.write(result)

        print(f"Результат сохранён в файл: {outfile}")
        return True

    except ValueError as e:
        print(f"Ошибка данных: {e}")
        return False
    except Exception as e:
        print(f"Ошибка при обработке: {e}")
        return False

def process_cipher(choice):
    # AES-128/192/256
    if choice in ('1', '2', '3'):
        aes_key_len = {'1': 16, '2': 24, '3': 32}[choice]
        cipher_name = f"AES-{aes_key_len*8}"

        key = input_key(cipher_name, aes_key_len)
        if key is None:
            return

        round_keys, Nr = aes_key_expansion(key)
        encrypt_block = lambda b: aes_encrypt_block(b, round_keys, Nr)
        decrypt_block = lambda b: aes_decrypt_block(b, round_keys, Nr)
        block_size = 16

    # Кузнечик
    elif choice == '4':
        cipher_name = "Кузнечик"

        key = input_key(cipher_name, 32)
        if key is None:
            return

        round_keys = kuz_key_expansion(key)
        encrypt_block = lambda b: kuz_encrypt_block(b, round_keys)
        decrypt_block = lambda b: kuz_decrypt_block(b, round_keys)
        block_size = 16

    else:
        return

    print("\n" + "=" * 60)
    print(f"   РАБОТА С ШИФРОМ: {cipher_name}")
    print("=" * 60)

    mode = select_mode()
    if mode == '6':
        return

    operation = select_operation()
    if operation == '3':
        return

    iv = None
    ctr = None

    # Для CBC/CFB/OFB нужен IV
    if mode in ('2', '3', '4'):
        iv = input_iv_ctr('IV', 16)
        if iv is None:
            return

    # Для CTR нужен counter
    if mode == '5':
        ctr = input_iv_ctr('CTR', 16)
        if ctr is None:
            return

    print_section("ВЫБОР ФАЙЛА")
    filename = input("Введите имя файла: ").strip()
    if not filename:
        print("Имя файла не может быть пустым.")
        enter()
        return

    ok = process_file(filename, operation, mode,
                      encrypt_block, decrypt_block, block_size,
                      iv=iv, ctr=ctr)

    print("\nОперация выполнена успешно." if ok else "\nОперация не выполнена.")
    enter()

def main():
    print_header()
    while True:
        print("\n" + "=" * 60)
        print("   ГЛАВНОЕ МЕНЮ")
        print("=" * 60)
        print("1. AES-128")
        print("2. AES-192")
        print("3. AES-256")
        print("4. Кузнечик")
        print("5. Выход")
        print("=" * 60)

        choice = input("\nВаш выбор: ").strip()

        if choice in ('1', '2', '3', '4'):
            process_cipher(choice)
        elif choice == '5':
            print("\n" + "=" * 60)
            print("   СПАСИБО ЗА ИСПОЛЬЗОВАНИЕ ПРОГРАММЫ!")
            print("=" * 60)
            break
        else:
            print("Неверный ввод. Выберите 1, 2, 3, 4 или 5.")

if __name__ == "__main__":
    main()

#/Users/moonzy/All/VSC/Python/test.txt
