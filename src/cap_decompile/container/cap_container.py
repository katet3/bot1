from pathlib import Path

from .zip_reader import ZipLimits, ZipReader

REQUIRED_COMPONENTS = {
    "Header.cap",
    "Directory.cap",
    "Import.cap",
    "ConstantPool.cap",
    "Class.cap",
    "Method.cap",
    "StaticField.cap",
    "RefLocation.cap",
    "Descriptor.cap",
}


class CAPContainer:
    def __init__(self, path: Path, *, limits: ZipLimits | None = None):
        self.path_ = Path(path)
        self.reader_ = ZipReader(self.path_, limits=limits)
        self.components_: dict[str, bytes] = {}
        self.component_directory_: str | None = None

    def load(self) -> None:
        selected = self.reader_.readSelected(self._selectComponents)
        components = {name.rsplit("/", 1)[1]: data for name, data in selected.items()}
        directory = next(iter(selected)).rsplit("/", 1)[0]

        self.components_ = components
        self.component_directory_ = directory

    def _selectComponents(self, names: tuple[str, ...]) -> list[str]:
        packages: dict[str, list[str]] = {}
        for name in names:
            parts = name.split("/")
            if not name.endswith(".cap") or "javacard" not in parts[:-1]:
                continue
            if parts[-2] != "javacard":
                raise ValueError(f"CAP component must be directly inside javacard/: {name!r}")
            directory = "/".join(parts[:-1])
            packages.setdefault(directory, []).append(name)
        if len(packages) > 1:
            raise ValueError(
                "Multiple CAP component directories are unsupported: " + ", ".join(sorted(packages))
            )
        selected = next(iter(packages.values()), [])
        self._validate({name.rsplit("/", 1)[1] for name in selected})
        return selected

    @staticmethod
    def _validate(names: set[str]) -> None:
        missing = REQUIRED_COMPONENTS - names
        if missing:
            raise ValueError("Missing CAP components: " + ", ".join(sorted(missing)))

    def getComponent(self, name: str) -> bytes:
        return self.components_[name]

    def getOptionalComponent(self, name: str) -> bytes | None:
        """Return None only for an absent entry; present empty data stays bytes."""
        return self.components_.get(name)
