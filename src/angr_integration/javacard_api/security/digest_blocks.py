from struct import unpack

WORD_MASK = 0xFFFFFFFF
SHA_ROUND_CONSTANTS = (
    0x428A2F98D728AE22,
    0x7137449123EF65CD,
    0xB5C0FBCFEC4D3B2F,
    0xE9B5DBA58189DBBC,
    0x3956C25BF348B538,
    0x59F111F1B605D019,
    0x923F82A4AF194F9B,
    0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242,
    0x12835B0145706FBE,
    0x243185BE4EE4B28C,
    0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F,
    0x80DEB1FE3B1696B1,
    0x9BDC06A725C71235,
    0xC19BF174CF692694,
    0xE49B69C19EF14AD2,
    0xEFBE4786384F25E3,
    0x0FC19DC68B8CD5B5,
    0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275,
    0x4A7484AA6EA6E483,
    0x5CB0A9DCBD41FBD4,
    0x76F988DA831153B5,
    0x983E5152EE66DFAB,
    0xA831C66D2DB43210,
    0xB00327C898FB213F,
    0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2,
    0xD5A79147930AA725,
    0x06CA6351E003826F,
    0x142929670A0E6E70,
    0x27B70A8546D22FFC,
    0x2E1B21385C26C926,
    0x4D2C6DFC5AC42AED,
    0x53380D139D95B3DF,
    0x650A73548BAF63DE,
    0x766A0ABB3C77B2A8,
    0x81C2C92E47EDAEE6,
    0x92722C851482353B,
    0xA2BFE8A14CF10364,
    0xA81A664BBC423001,
    0xC24B8B70D0F89791,
    0xC76C51A30654BE30,
    0xD192E819D6EF5218,
    0xD69906245565A910,
    0xF40E35855771202A,
    0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8,
    0x1E376C085141AB53,
    0x2748774CDF8EEB99,
    0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63,
    0x4ED8AA4AE3418ACB,
    0x5B9CCA4F7763E373,
    0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC,
    0x78A5636F43172F60,
    0x84C87814A1F0AB72,
    0x8CC702081A6439EC,
    0x90BEFFFA23631E28,
    0xA4506CEBDE82BDE9,
    0xBEF9A3F7B2C67915,
    0xC67178F2E372532B,
    0xCA273ECEEA26619C,
    0xD186B8C721C0C207,
    0xEADA7DD6CDE0EB1E,
    0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA,
    0x0A637DC5A2C898A6,
    0x113F9804BEF90DAE,
    0x1B710B35131C471B,
    0x28DB77F523047D84,
    0x32CAAB7B40C72493,
    0x3C9EBE0A15C9BEBC,
    0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6,
    0x597F299CFC657E2A,
    0x5FCB6FAB3AD6FAEC,
    0x6C44198C4A475817,
)
MD5_CONSTANTS = (
    0xD76AA478,
    0xE8C7B756,
    0x242070DB,
    0xC1BDCEEE,
    0xF57C0FAF,
    0x4787C62A,
    0xA8304613,
    0xFD469501,
    0x698098D8,
    0x8B44F7AF,
    0xFFFF5BB1,
    0x895CD7BE,
    0x6B901122,
    0xFD987193,
    0xA679438E,
    0x49B40821,
    0xF61E2562,
    0xC040B340,
    0x265E5A51,
    0xE9B6C7AA,
    0xD62F105D,
    0x02441453,
    0xD8A1E681,
    0xE7D3FBC8,
    0x21E1CDE6,
    0xC33707D6,
    0xF4D50D87,
    0x455A14ED,
    0xA9E3E905,
    0xFCEFA3F8,
    0x676F02D9,
    0x8D2A4C8A,
    0xFFFA3942,
    0x8771F681,
    0x6D9D6122,
    0xFDE5380C,
    0xA4BEEA44,
    0x4BDECFA9,
    0xF6BB4B60,
    0xBEBFBC70,
    0x289B7EC6,
    0xEAA127FA,
    0xD4EF3085,
    0x04881D05,
    0xD9D4D039,
    0xE6DB99E5,
    0x1FA27CF8,
    0xC4AC5665,
    0xF4292244,
    0x432AFF97,
    0xAB9423A7,
    0xFC93A039,
    0x655B59C3,
    0x8F0CCC92,
    0xFFEFF47D,
    0x85845DD1,
    0x6FA87E4F,
    0xFE2CE6E0,
    0xA3014314,
    0x4E0811A1,
    0xF7537E82,
    0xBD3AF235,
    0x2AD7D2BB,
    0xEB86D391,
)
MD5_ROTATIONS = ((7, 12, 17, 22), (5, 9, 14, 20), (4, 11, 16, 23), (6, 10, 15, 21))


def _rotateLeft(value, distance):
    value &= WORD_MASK
    return ((value << distance) | (value >> (32 - distance))) & WORD_MASK


def _rotateRight(value, distance, width):
    return (value >> distance) | ((value << (width - distance)) & ((1 << width) - 1))


def _combine(initial, updated, mask):
    return tuple((left + right) & mask for left, right in zip(initial, updated, strict=True))


def compressSha1(initial, block):
    schedule = list(unpack(">16I", block))
    for index in range(16, 80):
        word = (
            schedule[index - 3] ^ schedule[index - 8] ^ schedule[index - 14] ^ schedule[index - 16]
        )
        schedule.append(_rotateLeft(word, 1))
    first, second, third, fourth, fifth = initial
    for index, word in enumerate(schedule):
        if index < 20:
            mixed = ((second & third) | (~second & fourth)) + 0x5A827999
        elif index < 40:
            mixed = (second ^ third ^ fourth) + 0x6ED9EBA1
        elif index < 60:
            mixed = ((second & third) | (second & fourth) | (third & fourth)) + 0x8F1BBCDC
        else:
            mixed = (second ^ third ^ fourth) + 0xCA62C1D6
        updated = (_rotateLeft(first, 5) + mixed + fifth + word) & WORD_MASK
        first, second, third, fourth, fifth = updated, first, _rotateLeft(second, 30), third, fourth
    return _combine(initial, (first, second, third, fourth, fifth), WORD_MASK)


def compressSha2(initial, block):
    if len(block) == 64:
        width, rounds = 32, 64
        schedule = list(unpack(">16I", block))
        lower, upper = (7, 18, 3), (17, 19, 10)
        first_rotations, second_rotations = (2, 13, 22), (6, 11, 25)
    else:
        width, rounds = 64, 80
        schedule = list(unpack(">16Q", block))
        lower, upper = (1, 8, 7), (19, 61, 6)
        first_rotations, second_rotations = (28, 34, 39), (14, 18, 41)
    mask = (1 << width) - 1

    def smallSigma(word, rotations):
        left, right, shift = rotations
        return _rotateRight(word, left, width) ^ _rotateRight(word, right, width) ^ (word >> shift)

    def largeSigma(word, rotations):
        first, second, third = rotations
        return (
            _rotateRight(word, first, width)
            ^ _rotateRight(word, second, width)
            ^ _rotateRight(word, third, width)
        )

    for index in range(16, rounds):
        word = schedule[index - 16] + smallSigma(schedule[index - 15], lower)
        word += schedule[index - 7] + smallSigma(schedule[index - 2], upper)
        schedule.append(word & mask)
    a, b, c, d, e, f, g, h = initial
    for index, word in enumerate(schedule):
        constant = SHA_ROUND_CONSTANTS[index] >> (64 - width)
        choice = (e & f) ^ (~e & g)
        majority = (a & b) ^ (b & c) ^ (a & c)
        first = h + largeSigma(e, second_rotations) + choice + constant + word
        second = largeSigma(a, first_rotations) + majority
        a, b, c, d, e, f, g, h = (first + second) & mask, a, b, c, (d + first) & mask, e, f, g
    return _combine(initial, (a, b, c, d, e, f, g, h), mask)


def compressMd5(initial, block):
    words = unpack("<16I", block)
    a, b, c, d = initial
    for index, constant in enumerate(MD5_CONSTANTS):
        group = index // 16
        if group == 0:
            mixed, position = (b & c) | (~b & d), index
        elif group == 1:
            mixed, position = (d & b) | (~d & c), (5 * index + 1) % 16
        elif group == 2:
            mixed, position = b ^ c ^ d, (3 * index + 5) % 16
        else:
            mixed, position = c ^ (b | ~d), (7 * index) % 16
        shift = MD5_ROTATIONS[group][index % 4]
        updated = b + _rotateLeft(a + mixed + constant + words[position], shift)
        a, b, c, d = d, updated & WORD_MASK, b, c
    return _combine(initial, (a, b, c, d), WORD_MASK)


RIPEMD_WORDS = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8),
    (3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12),
    (1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2),
    (4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13),
    (5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12),
    (6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2),
    (15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13),
    (8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14),
    (12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11),
)
RIPEMD_ROTATIONS = (
    (11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8),
    (7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12),
    (11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5),
    (11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12),
    (9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6),
    (8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6),
    (9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11),
    (9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5),
    (15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8),
    (8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11),
)
RIPEMD_CONSTANTS = (
    0,
    0x5A827999,
    0x6ED9EBA1,
    0x8F1BBCDC,
    0xA953FD4E,
    0x50A28BE6,
    0x5C4DD124,
    0x6D703EF3,
    0x7A6D76E9,
    0,
)


def _ripemdMix(group, x, y, z):
    if group == 0:
        return x ^ y ^ z
    if group == 1:
        return (x & y) | (~x & z)
    if group == 2:
        return (x | ~y) ^ z
    if group == 3:
        return (x & z) | (y & ~z)
    return x ^ (y | ~z)


def compressRipemd160(initial, block):
    words = unpack("<16I", block)

    def processLane(start):
        a, b, c, d, e = initial
        for group in range(start, start + 5):
            mix = group if start == 0 else 9 - group
            for index, shift in zip(RIPEMD_WORDS[group], RIPEMD_ROTATIONS[group], strict=True):
                value = a + _ripemdMix(mix, b, c, d) + words[index] + RIPEMD_CONSTANTS[group]
                updated = (_rotateLeft(value, shift) + e) & WORD_MASK
                a, b, c, d, e = e, updated, b, _rotateLeft(c, 10), d
        return a, b, c, d, e

    left = processLane(0)
    right = processLane(5)
    return tuple(
        (initial[(i + 1) % 5] + left[(i + 2) % 5] + right[(i + 3) % 5]) & WORD_MASK
        for i in range(5)
    )
