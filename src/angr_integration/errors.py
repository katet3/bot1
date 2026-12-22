class LoaderError(ValueError):
    pass


class DependencyError(RuntimeError):
    pass


class ExecutionNotReady(LoaderError):
    """Loading succeeded, but this method needs more execution support."""


class HeapError(LoaderError):
    """Ошибка памяти или ограничение модели с условием возникновения."""

    def __init__(self, code, message, *, condition=None):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.condition = condition
