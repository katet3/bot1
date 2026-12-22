from struct import pack


def exampleExport(
    *,
    minor=1,
    aid="f001020304",
    version=(1, 0),
    name="sample/Device",
    token=0,
    interface=False,
    methods=((0, 9, "first", "()V"), (1, 9, "second", "()V")),
    fields=(),
):
    """Формирует небольшую библиотеку EXP без зависимости от SDK."""
    pool = []

    def add(data):
        pool.append(data)
        return len(pool) - 1

    def text(value):
        data = value.encode("utf-8")
        return add(pack(">BH", 1, len(data)) + data)

    def classRef(value):
        return add(pack(">BH", 7, text(value)))

    def package(package_name, identifier, release):
        data = bytes.fromhex(identifier)
        return add(
            pack(">BBHBBB", 13, 1, text(package_name), release[1], release[0], len(data)) + data
        )

    owner = package(name.split("/")[0], aid, version)
    base = classRef("java/lang/Object")
    extra = b""
    if minor >= 3:
        extra = pack(">BH", 1, package("java/lang", "a0000000620001", (1, 0)))
    flags = 0x601 if interface else 1
    entry = pack(">BHHHHBH", token, flags, classRef(name), 1, base, 0, len(fields))
    for number, access, field_name, descriptor, value in fields:
        entry += pack(
            ">BHHHH", number, access, text(field_name), text(descriptor), int(value is not None)
        )
        if value is not None:
            entry += pack(">HIH", text("ConstantValue"), 2, add(pack(">Bi", 3, value)))
    entry += pack(">H", len(methods))
    for number, access, method_name, descriptor in methods:
        entry += pack(">BHHH", number, access, text(method_name), text(descriptor))
    if minor >= 3:
        entry += bytes([0])
    header = pack(">IBBH", 0x00FACADE, minor, 2, len(pool))
    return header + b"".join(pool) + pack(">H", owner) + extra + b"\x01" + entry
