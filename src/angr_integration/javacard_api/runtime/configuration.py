from dataclasses import dataclass

from ...errors import LoaderError


@dataclass(frozen=True)
class CardConfiguration:
    """Параметры транспорта и размеры памяти в байтах для одного сеанса."""

    version: int = 0x0300
    protocol: int = 1
    in_block_size: int = 254
    out_block_size: int = 254
    node_address: int = 0
    persistent_bytes: int = 65536
    reset_bytes: int = 16384
    deselect_bytes: int = 16384
    commit_bytes: int = 4096

    def __post_init__(self):
        if type(self.protocol) is not int or self.protocol not in (0, 1):
            raise LoaderError("Expected contacted protocol T=0 or T=1")
        for value, maximum, name in (
            (self.version, 32767, "version"),
            (self.node_address, 255, "node_address"),
            (self.in_block_size, 254, "in_block_size"),
            (self.out_block_size, 254, "out_block_size"),
            (self.commit_bytes, 0x7FFFFFFF, "commit_bytes"),
            (self.persistent_bytes, 0x7FFFFFFF, "persistent_bytes"),
            (self.reset_bytes, 0x7FFFFFFF, "reset_bytes"),
            (self.deselect_bytes, 0x7FFFFFFF, "deselect_bytes"),
        ):
            if type(value) is not int or not 0 <= value <= maximum:
                raise LoaderError(f"Invalid {name}")
        if self.in_block_size < 1 or self.out_block_size < 3:
            raise LoaderError("Invalid T=1 block size")
