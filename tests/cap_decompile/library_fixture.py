import warnings
import zipfile
from struct import pack


def libraryComponents():
    """Пакет CAP 2.2 без апплетов с двумя статическими методами, возвращающими void."""
    aid = bytes.fromhex("F001020304")
    header = pack(">IBBBBBB", 0xDECAFFED, 2, 2, 0, 0, 1, len(aid)) + aid + b"\x00"
    class_info = pack(">HBH7B", 0, 0, 0xFFFF, 0, 0, 0, 0, 0, 0, 0)
    method_body = b"\x00\x00\x7a"
    methods = b"\x00" + method_body * 2
    descriptor = pack(">BBBHBHH", 1, 0, 1, 2, 0, 0, 2)
    for token in range(2):
        method_offset = 1 + token * len(method_body)
        descriptor += pack(">BBHHHHH", token, 0x09, method_offset, 2, 1, 0, 0)
    descriptor += b"\x00\x00\x01\x10"
    components = {
        1: ("Header", header),
        4: ("Import", b"\x00"),
        5: ("ConstantPool", bytes(2)),
        6: ("Class", class_info),
        7: ("Method", methods),
        8: ("StaticField", bytes(10)),
        9: ("RefLocation", bytes(4)),
        11: ("Descriptor", descriptor),
    }
    sizes = [0] * 12
    sizes[1] = 33
    for tag, (_, payload) in components.items():
        sizes[tag - 1] = len(payload)
    components[2] = ("Directory", pack(">12H", *sizes) + bytes(9))
    return {
        f"{name}.cap": pack(">BH", tag, len(payload)) + payload
        for tag, (name, payload) in components.items()
    }


def entriesFor(parts, directory="pkg/javacard"):
    return [(directory + "/" + name, data) for name, data in parts.items()]


def writeZip(path, entries, compression=zipfile.ZIP_STORED):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", UserWarning)
        with zipfile.ZipFile(path, "w", compression=compression) as archive:
            for name, data in entries:
                archive.writestr(name, data)
