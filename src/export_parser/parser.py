from pathlib import Path

from src.cap_decompile.components.binary_reader import BinaryParseError, BinaryReader

from .descriptors import className, fieldType, methodTypes
from .model import (
    ExportClass,
    ExportError,
    ExportField,
    ExportFile,
    ExportMethod,
    ExportPackage,
)

MAGIC = 0x00FACADE
SUPPORTED_VERSIONS = {(2, 1), (2, 2), (2, 3)}


def _decodeString(raw):
    """Декодирует Modified UTF-8, включая нулевой символ и суррогатные пары."""
    if 0 in raw or any(byte >= 0xF0 for byte in raw):
        raise ExportError("Invalid byte in modified UTF-8")
    try:
        text = raw.replace(b"\xc0\x80", b"\0").decode("utf-8", "surrogatepass")
        return text.encode("utf-16-be", "surrogatepass").decode("utf-16-be")
    except UnicodeError as error:
        raise ExportError("Invalid modified UTF-8") from error


def _checkUnique(keys, label):
    seen = set()
    for key in keys:
        if key in seen:
            raise ExportError(f"Duplicate {label} {key}")
        seen.add(key)


class ExportParser:
    """Читает таблицу констант и публичные объявления одного файла EXP."""

    def __init__(self, data):
        self.reader_ = BinaryReader(data)
        self.pool_ = []
        self.version_ = None

    def _version(self):
        minor = self.reader_.readUnsignedByte()
        return self.reader_.readUnsignedByte(), minor

    def _constant(self):
        reader = self.reader_
        tag = reader.readUnsignedByte()
        if tag == 1:
            value = _decodeString(reader.readBytes(reader.readUnsignedShort()))
        elif tag == 3:
            value = int.from_bytes(reader.readBytes(4), "big", signed=True)
        elif tag == 7:
            value = reader.readUnsignedShort()
        elif tag == 13:
            flags = reader.readUnsignedByte()
            name = reader.readUnsignedShort()
            version = self._version()
            length = reader.readUnsignedByte()
            if not 5 <= length <= 16:
                raise ExportError(f"Invalid package AID length {length}")
            value = (name, reader.readBytes(length).hex(), version, flags)
        else:
            raise ExportError(f"Unknown constant pool tag {tag}")
        return tag, value

    def _get(self, index, tag):
        if index >= len(self.pool_) or self.pool_[index][0] != tag:
            raise ExportError(f"Expected constant tag {tag} at pool index {index}")
        return self.pool_[index][1]

    def _package(self, index):
        name, aid, version, flags = self._get(index, 13)
        return ExportPackage(className(self._get(name, 1)), aid, version, flags)

    def _className(self, index):
        return className(self._get(self._get(index, 7), 1))

    def _text(self):
        return self._get(self.reader_.readUnsignedShort(), 1)

    def _member(self):
        token = self.reader_.readUnsignedByte()
        flags = self.reader_.readUnsignedShort()
        return token, flags, self._text(), self._text()

    def _field(self):
        reader = self.reader_
        token, flags, name, descriptor = self._member()
        value = None
        for _ in range(reader.readUnsignedShort()):
            attribute = self._text()
            length = reader.readUnsignedInt()
            if attribute != "ConstantValue":
                reader.skip(length)
            else:
                if value is not None or length != 2:
                    raise ExportError(f"Invalid ConstantValue for {name}")
                value = self._get(reader.readUnsignedShort(), 3)
        return ExportField(token, flags, name, fieldType(descriptor), value)

    def _method(self):
        token, flags, name, descriptor = self._member()
        parameters, returns = methodTypes(descriptor)
        if name == "<init>" and (flags & 8 or returns != "void"):
            raise ExportError("Invalid exported constructor")
        return ExportMethod(token, flags, name, parameters, returns)

    def _class(self):
        reader = self.reader_
        token = reader.readUnsignedByte()
        flags = reader.readUnsignedShort()
        name = self._className(reader.readUnsignedShort())
        supers = tuple(
            self._className(reader.readUnsignedShort()) for _ in range(reader.readUnsignedShort())
        )
        interfaces = tuple(
            self._className(reader.readUnsignedShort()) for _ in range(reader.readUnsignedByte())
        )
        fields = tuple(self._field() for _ in range(reader.readUnsignedShort()))
        methods = tuple(self._method() for _ in range(reader.readUnsignedShort()))
        inherited = reader.readUnsignedByte() if self.version_ >= (2, 3) else None
        entry = ExportClass(token, flags, name, supers, interfaces, fields, methods, inherited)
        _checkUnique(((f.static, f.token) for f in fields if f.token != 255), f"field in {name}")
        _checkUnique(
            ((m.referenceTag(entry.interface), m.token) for m in methods), f"method in {name}"
        )
        return entry

    def parse(self):
        reader = self.reader_
        if reader.readUnsignedInt() != MAGIC:
            raise ExportError("Invalid EXP magic")
        self.version_ = self._version()
        if self.version_ not in SUPPORTED_VERSIONS:
            raise ExportError(f"Unsupported EXP format {self.version_}")
        self.pool_ = [self._constant() for _ in range(reader.readUnsignedShort())]
        for index, (tag, _) in enumerate(self.pool_):
            if tag == 7:
                self._className(index)
            elif tag == 13:
                self._package(index)
        package = self._package(reader.readUnsignedShort())
        count = reader.readUnsignedByte() if self.version_ >= (2, 3) else 0
        references = tuple(self._package(reader.readUnsignedShort()) for _ in range(count))
        classes = tuple(self._class() for _ in range(reader.readUnsignedByte()))
        _checkUnique((item.token for item in classes), "class token")
        _checkUnique((item.name for item in classes), "class name")
        if reader.remaining():
            raise ExportError("Trailing bytes after export tables")
        return ExportFile(self.version_, package, references, classes)


def parseExport(data: bytes, *, source="<bytes>") -> ExportFile:
    parser = ExportParser(data)
    try:
        return parser.parse()
    except (BinaryParseError, ExportError) as error:
        raise ExportError(f"{source} at offset {parser.reader_.tell()}: {error}") from error


def loadExport(path: Path | str) -> ExportFile:
    return parseExport(Path(path).read_bytes(), source=path)


def loadExports(paths):
    """Принимает файлы EXP и каталоги SDK. Повторяющиеся копии одного пакета пропускает."""
    if isinstance(paths, (str, Path, ExportFile)):
        paths = (paths,)
    loaded = {}
    sources = {}
    for location in paths:
        if isinstance(location, ExportFile):
            files = [location]
        else:
            path = Path(location)
            files = (
                sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() == ".exp")
                if path.is_dir()
                else [path]
            )
            if not files:
                raise ExportError(f"No EXP files in {path}")
        for file in files:
            export = file if isinstance(file, ExportFile) else loadExport(file)
            source = export.package.name if isinstance(file, ExportFile) else file
            key = export.package.key
            if key in loaded and export != loaded[key]:
                raise ExportError(f"Conflicting exports for {key} in {sources[key]} and {source}")
            loaded[key] = export
            sources[key] = source
    return tuple(loaded.values())
