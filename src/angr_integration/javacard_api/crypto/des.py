from ...errors import HeapError


def desCrypt(data, key, mode, algorithm, iv):
    """DES and EDE 2/3-key DES; primitive composition permits degenerate keys."""
    from Crypto.Cipher import DES

    if (
        len(key) not in (8, 16, 24)
        or len(data) % 8
        or len(iv) != 8
        or mode not in (1, 2)
        or algorithm not in (1, 5)
    ):
        raise HeapError("crypto_arguments", "Invalid DES profile arguments")
    first_cipher = DES.new(key[:8], DES.MODE_ECB)
    second_cipher = DES.new(key[8:16], DES.MODE_ECB) if len(key) > 8 else None
    third_cipher = (
        DES.new(key[16:24] if len(key) == 24 else key[:8], DES.MODE_ECB) if second_cipher else None
    )

    def transform(block):
        if mode == 2:
            return (
                third_cipher.encrypt(second_cipher.decrypt(first_cipher.encrypt(block)))
                if second_cipher
                else first_cipher.encrypt(block)
            )
        return (
            first_cipher.decrypt(second_cipher.encrypt(third_cipher.decrypt(block)))
            if second_cipher
            else first_cipher.decrypt(block)
        )

    output, chain = bytearray(), iv
    for offset in range(0, len(data), 8):
        block = data[offset : offset + 8]
        if algorithm == 1 and mode == 2:
            encoded = transform(
                bytes(
                    block_byte ^ chain_byte
                    for block_byte, chain_byte in zip(block, chain, strict=True)
                )
            )
            chain = encoded
        elif algorithm == 1:
            encoded = bytes(
                block_byte ^ chain_byte
                for block_byte, chain_byte in zip(transform(block), chain, strict=True)
            )
            chain = block
        else:
            encoded = transform(block)
        output.extend(encoded)
    return bytes(output)
