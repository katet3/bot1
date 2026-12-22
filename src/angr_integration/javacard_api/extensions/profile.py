from dataclasses import replace

from src.pysoot_adapter import ClassMetadata

from ..exception_profile import ExceptionAPI
from ..java_lang import objectEquals


class ExtensionAPI(ExceptionAPI):
    """Регистрирует расширение по точной сигнатуре, с возможностью подставить токены из EXP."""

    def __init__(self, package):
        super().__init__()
        self.package_ = package
        self.classes_ = []

    def declare(
        self, token, implementation, parent="java.lang.Object", *, abstract=False, final=False
    ):
        name = implementation.class_name_
        attrs = ("PUBLIC",)
        if abstract:
            attrs += ("ABSTRACT",)
        if final:
            attrs += ("FINAL",)
        self.classes_.append(ClassMetadata(name, parent, attrs=attrs))
        self.bind(
            self.package_,
            (token, 3, 0),
            name,
            "equals",
            ("java.lang.Object",),
            "boolean",
            objectEquals,
        )

    def acceptsReceiver(self, model, actual, schema):
        return schema.assignable(actual, model.owner)

    def applyExport(self, export):
        implementations = {
            (model.owner, model.name, model.params, model.returns, model.static): model
            for model in self.models_.values()
        }
        bound = {}
        for declaration in export.classes:
            for method in declaration.methods:
                signature = (
                    declaration.name,
                    method.name,
                    method.parameters,
                    method.returns,
                    method.static,
                )
                model = implementations.get(signature)
                if model is not None:
                    tag = method.referenceTag(declaration.interface)
                    key = f"{self.package_}:c{declaration.token}:t{tag}:m{method.token}"
                    bound[key] = replace(model, key=key, token=None if tag == 6 else method.token)
        self.models_ = bound
