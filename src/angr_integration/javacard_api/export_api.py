from inspect import signature

from src.pysoot_adapter import ClassMetadata

from ..errors import LoaderError
from .model import JavaCardAPI


class ExportAPI(JavaCardAPI):
    """Связывает статические методы внешнего пакета с обработчиками по сигнатуре из EXP."""

    def __init__(self, export):
        super().__init__()
        self.export_ = export
        self.name_ = export.package.key
        self.classes_ = ()

    def bindStatic(self, owner, name, parameters, returns, handler, *, required=True):
        matches = [
            (declaration, method)
            for declaration in self.export_.classes
            if declaration.name == owner
            for method in declaration.methods
            if method.static
            and (method.name, method.parameters, method.returns)
            == (name, tuple(parameters), returns)
        ]
        if not required and not matches:
            return False
        if len(matches) != 1:
            raise LoaderError(
                f"Expected one static method {owner}.{name}{parameters} in {self.name_}"
            )
        declaration, method = matches[0]
        try:
            signature(handler).bind(None, *method.parameters)
        except (ValueError, TypeError) as error:
            raise LoaderError(f"Invalid handler for {owner}.{name}") from error
        self.bind(
            self.name_,
            (declaration.token, 6, method.token),
            owner,
            name,
            method.parameters,
            returns,
            handler,
            static=True,
        )
        if not any(item.name == owner for item in self.classes_):
            self.classes_ += (ClassMetadata(owner, "java.lang.Object", attrs=("PUBLIC",)),)
        return True
