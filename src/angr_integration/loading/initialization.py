from ..errors import HeapError


class InitializationPlan:
    """Сопоставляет первое активное использование класса с цепочкой инициализаторов."""

    def __init__(self, program, schema):
        self.schema_ = schema
        self.methods_ = {
            method.class_name: key
            for key, method in program.methods.items()
            if method.name == "<clinit>"
        }
        self.before_ = {}

    def record(self, method_key, label, owner):
        if not self.methods_ or owner not in self.schema_.classes_:
            return ()
        chain = [
            self.methods_[cls.name]
            for cls in reversed(self.schema_.lineage(owner))
            if cls.name in self.methods_
        ]
        if chain:
            site = method_key, label
            self.before_[site] = tuple(dict.fromkeys((*self.before_.get(site, ()), *chain)))
        return chain

    def pending(self, heap, source):
        for key in self.before_.get((source.method_key, source.unit_label), ()):
            status = heap.initializers_.get(heap.contextKey(key))
            if status == "failed":
                raise HeapError("class_initialization", f"Initializer previously failed: {key}")
            if status is None:
                return key
        return None
