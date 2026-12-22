from collections.abc import Callable
from dataclasses import dataclass

from ..errors import HeapError, LoaderError
from .framework import APDU, Applet


@dataclass(frozen=True)
class APIModel:
    key: str
    owner: str
    name: str
    params: tuple[str, ...]
    returns: str
    static: bool
    handler: Callable | None
    token: int | None = None


class JavaCardAPI:
    """Связывает ссылки из CAP с реализациями методов выбранного профиля."""

    def __init__(self):
        self.models_: dict[str, APIModel] = {}
        self.receiver_types_ = {APDU.class_name_: APDU.class_name_}

    def bind(
        self,
        package: str,
        tokens: tuple[int, int, int],
        owner: str,
        name: str,
        parameters: tuple[str, ...],
        returns: str,
        handler: Callable | None,
        *,
        static: bool = False,
    ) -> None:
        class_token, tag, method_token = tokens
        key = f"{package}:c{class_token}:t{tag}:m{method_token}"
        if key in self.models_:
            raise LoaderError(f"Duplicate Java Card API binding: {key}")
        self.models_[key] = APIModel(
            key,
            owner,
            name,
            parameters,
            returns,
            static,
            handler,
            None if static or name == "<init>" else method_token,
        )

    def lookup(self, reference):
        model = self.models_.get(reference.key)
        if model and (model.owner, model.name, model.params, model.returns, model.static) != (
            reference.owner,
            reference.name,
            tuple(reference.params),
            reference.returns,
            reference.is_static,
        ):
            raise HeapError(
                "api_binding", f"API name/signature disagrees with token identity: {reference.key}"
            )
        return model

    def acceptsReceiver(self, model, actual, schema):
        if model.owner == Applet.class_name_:
            return schema.assignable(actual, model.owner)
        return model.owner in self.receiver_types_ and actual == self.receiver_types_[model.owner]

    def invoke(self, state, model, receiver, args):
        if model.handler is None:
            raise HeapError(
                "missing_body", f"Callback requires an implementation in the CAP: {model.key}"
            )
        state.javacard.event(model.owner + "." + model.name)
        if model.static:
            return model.handler(state, *args)
        state.cap_heap.validateReference(receiver, model.owner, nullable=False)
        return model.handler(state, receiver, *args)


class ClassBindings:
    """Регистрирует методы одного класса по токенам из таблицы экспорта пакета."""

    def __init__(self, profile: JavaCardAPI, package: str, class_token: int, implementation):
        self.profile_ = profile
        self.package_ = package
        self.class_token_ = class_token
        self.implementation_ = implementation

    def _bind(self, tag, token, handler, parameters, returns, name=None, *, static=False):
        self.profile_.bind(
            self.package_,
            (self.class_token_, tag, token),
            self.implementation_.class_name_,
            name or handler.__name__,
            parameters,
            returns,
            handler,
            static=static,
        )

    def constructor(self, token, parameters=(), *, handler=None):
        self._bind(
            6, token, handler or self.implementation_.initialize, parameters, "void", "<init>"
        )

    def virtual(self, token, handler, parameters=(), returns="void", *, name=None):
        self._bind(3, token, handler, parameters, returns, name)

    def interface(self, token, handler, parameters=(), returns="void"):
        self._bind(1, token, handler, parameters, returns)

    def static(self, token, handler, parameters=(), returns="void", *, name=None):
        self._bind(6, token, handler, parameters, returns, name, static=True)
