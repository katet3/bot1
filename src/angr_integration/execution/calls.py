from dataclasses import dataclass

from ..errors import HeapError


@dataclass(frozen=True)
class CallTarget:
    key: str | None
    model: object | None
    owner: str
    params: tuple[str, ...]
    returns: str
    static: bool


def invocationMode(node):
    return {
        "SootStaticInvokeExpr": "static",
        "SootSpecialInvokeExpr": "special",
        "SootVirtualInvokeExpr": "virtual",
        "SootInterfaceInvokeExpr": "interface",
    }.get(type(node).__name__)


class CallResolver:
    def __init__(self, program, index, schema, api=None):
        self.program_, self.index_, self.schema_, self.api_ = program, index, schema, api
        self.metadata_ = {
            method.key: method
            for class_info in program.metadata.classes
            for method in class_info.methods
        }
        self.externals_ = {
            (method.owner, method.name, method.params): method
            for method in program.external_methods
        }

    def resolve(self, node, actual_type=None):
        mode = invocationMode(node)
        signature = node.class_name, node.method_name, tuple(node.method_params)
        if mode is None:
            raise HeapError("call_kind", f"Unsupported invocation {type(node).__name__}")
        static = mode == "static"
        key = self.index_.by_signature_.get(signature)
        if key is None:
            api_method = self._apiMethod(node, signature, static)
            token = api_method.token
        else:
            api_method = None
            token = self._declaredToken(node, key, signature, mode)
        if len(node.args) != len(signature[2]):
            raise HeapError("call_signature", f"Argument count disagrees with {signature}")
        if not static:
            actual_type = node.class_name if actual_type is None else actual_type
            key, api_method = self._dispatch(
                node, mode, signature, actual_type, key, api_method, token
            )
        if key is not None and "ABSTRACT" in self.program_.methods[key].attrs:
            raise HeapError("missing_body", f"Cannot invoke abstract declaration {key}")
        owner = self.program_.methods[key].class_name if key is not None else node.class_name
        return CallTarget(key, api_method, owner, signature[2], node.type, static)

    def _declaredToken(self, node, key, signature, mode):
        if (mode == "interface") != ("INTERFACE" in self.schema_.classes_[node.class_name].attrs):
            raise HeapError("interface_dispatch", f"Invocation mode disagrees with {signature}")
        declared = self.program_.methods[key]
        if ("STATIC" in declared.attrs) != (mode == "static") or declared.ret != node.type:
            raise HeapError("call_signature", f"Call disagrees with declaration: {signature}")
        if mode in ("virtual", "interface") and {"PRIVATE", "CONSTRUCTOR"}.intersection(
            declared.attrs
        ):
            raise HeapError("call_kind", f"Non-virtual method invoked virtually: {signature}")
        return self.metadata_[key].token

    def _apiMethod(self, node, signature, static):
        external = self.externals_.get(signature)
        model = (
            self.api_.lookup(external) if external is not None and self.api_ is not None else None
        )
        if model is None:
            identity = f"{external.key} " if external is not None else ""
            raise HeapError("external_call", f"Missing method/API model: {identity}{signature}")
        if model.static != static or model.returns != node.type:
            raise HeapError("call_signature", f"Call disagrees with API model: {signature}")
        return model

    def _dispatch(self, node, mode, signature, actual_type, key, api_method, token):
        if not self.schema_.assignable(actual_type, node.class_name):
            raise HeapError("call_receiver", f"{actual_type} is not a {node.class_name}")
        if mode == "interface":
            mapped = self._interfaceToken(actual_type, node.class_name, token)
            if mapped is not None:
                token = mapped
                key = api_method = None
            elif api_method is None:
                raise HeapError(
                    "interface_dispatch", f"Missing interface map for {actual_type}: {signature}"
                )
        if mode == "virtual" or (mode == "interface" and api_method is None):
            override = self._override(actual_type, node, token, mode)
            if override is not None:
                return override, None
        if api_method is not None and api_method.handler is None:
            raise HeapError(
                "missing_body", f"No CAP implementation of {signature} in {actual_type}"
            )
        if api_method is not None and not self.api_.acceptsReceiver(
            api_method, actual_type, self.schema_
        ):
            code = "interface_dispatch" if mode == "interface" else "api_receiver"
            raise HeapError(code, f"API model has no implementation for {actual_type}")
        if key is None and api_method is None:
            raise HeapError(
                "interface_dispatch",
                f"No implementation of {signature} in {actual_type} for token {token}",
            )
        return key, api_method

    def _override(self, actual_type, node, token, mode):
        """Выбирает ближайшее переопределение с совместимой сигнатурой."""
        if actual_type.endswith("[]"):
            return None
        for cls in self.schema_.lineage(actual_type):
            for candidate in cls.methods:
                if {"STATIC", "PRIVATE", "CONSTRUCTOR"}.intersection(candidate.attrs):
                    continue
                if token is not None:
                    if candidate.token != token:
                        continue
                elif candidate.name != node.method_name:
                    continue
                if candidate.params != tuple(node.method_params) or candidate.returns != node.type:
                    if token is None:
                        continue
                    code = "interface_dispatch" if mode == "interface" else "call_signature"
                    raise HeapError(
                        code, f"Signature mismatch for virtual token {token}: {candidate.key}"
                    )
                if mode == "interface" and "PUBLIC" not in candidate.attrs:
                    raise HeapError(
                        "interface_dispatch", f"Implementation is not public: {candidate.key}"
                    )
                if candidate.key not in self.program_.methods or "ABSTRACT" in candidate.attrs:
                    raise HeapError("missing_body", f"No executable override: {candidate.key}")
                return candidate.key
        return None

    def _interfaceToken(self, actual_type, interface, token):
        """Переводит токен интерфейса в виртуальный токен ближайшей реализации."""
        for cls in self.schema_.lineage(actual_type):
            for mapping in cls.interface_mappings:
                if mapping.interface != interface:
                    continue
                if token is None or not 0 <= token < len(mapping.virtual_tokens):
                    raise HeapError(
                        "interface_dispatch", f"Missing token {token} for {interface} in {cls.name}"
                    )
                return mapping.virtual_tokens[token]
        return None

    def potentialTargets(self, node):
        mode = invocationMode(node)
        if mode == "static":
            return (self.resolve(node),)
        if mode == "special":
            return (self.resolve(node, node.class_name),)

        types = [
            class_info.name
            for class_info in self.schema_.classes_.values()
            if not {"ABSTRACT", "INTERFACE"}.intersection(class_info.attrs)
            and self.schema_.assignable(class_info.name, node.class_name)
        ]
        if not types:
            return (self.resolve(node, node.class_name),)
        return tuple(self.resolve(node, receiver_type) for receiver_type in types)
