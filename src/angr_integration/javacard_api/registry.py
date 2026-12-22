from ..errors import DependencyError, LoaderError
from .model import JavaCardAPI


class JavaCardRegistry(JavaCardAPI):
    """Связывает версии пакетов Java Card с обработчиками и проверками получателя."""

    name_ = "auto"

    def __init__(self, providers=None, *, packages=None, exports=(), additional_providers=()):
        super().__init__()
        if providers is None:
            from .profiles import builtInProviders

            providers = builtInProviders(exports=exports)
        self.providers_ = {}
        declarations = {}
        for provider in (*providers, *additional_providers):
            active = False
            for key, model in provider.models_.items():
                package = key.partition(":")[0]
                if packages is not None and package not in packages:
                    continue
                if key in self.models_:
                    raise LoaderError(f"Duplicate Java Card API binding: {key}")
                self.models_[key] = model
                self.providers_[key] = provider
                active = True
            if active:
                for declaration in getattr(provider, "classes_", ()):
                    if declarations.setdefault(declaration.name, declaration) != declaration:
                        raise LoaderError(f"Conflicting Java Card class: {declaration.name}")
        self.classes_ = tuple(declarations.values())

    def acceptsReceiver(self, model, actual, schema):
        provider = self.providers_.get(model.key)
        if provider is None:
            return super().acceptsReceiver(model, actual, schema)
        return provider.acceptsReceiver(model, actual, schema)

    def invoke(self, state, model, receiver, args):
        try:
            provider = self.providers_.get(model.key)
            if provider is None:
                return super().invoke(state, model, receiver, args)
            return provider.invoke(state, model, receiver, args)
        except ImportError as error:
            raise DependencyError(
                f"Missing dependency for {model.owner}.{model.name}: {error}. "
                "Install requirements-javacard.txt"
            ) from error
