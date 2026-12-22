from src.pysoot_adapter import ClassMetadata

from .model import JavaCardAPI

JAVA_LANG = "a0000000620001@1.0"
JAVA_CLASSES = (
    "Object",
    "Throwable",
    "Exception",
    "RuntimeException",
    "IndexOutOfBoundsException",
    "ArrayIndexOutOfBoundsException",
    "NegativeArraySizeException",
    "NullPointerException",
    "ClassCastException",
    "ArithmeticException",
    "SecurityException",
    "ArrayStoreException",
)
PARENTS = {
    "Throwable": "Object",
    "Exception": "Throwable",
    "RuntimeException": "Exception",
    "ArrayIndexOutOfBoundsException": "IndexOutOfBoundsException",
}
JAVA_EXCEPTIONS = tuple(
    ClassMetadata("java.lang." + name, "java.lang." + PARENTS.get(name, "RuntimeException"))
    for name in JAVA_CLASSES[1:]
)


class JavaLangAPI(JavaCardAPI):
    """Конструкторы Object и исключений java.lang."""

    classes_ = JAVA_EXCEPTIONS

    def __init__(self):
        super().__init__()
        self.bind(
            JAVA_LANG, (0, 6, 0), "java.lang.Object", "<init>", (), "void", self.initializeObject
        )
        for token, declaration in enumerate(self.classes_, 1):
            self.bind(
                JAVA_LANG, (token, 6, 0), declaration.name, "<init>", (), "void", self.initialize
            )

    @staticmethod
    def initializeObject(state, receiver):
        state.cap_heap.validateReference(receiver, "java.lang.Object", nullable=False)

    @staticmethod
    def initialize(state, receiver):
        state.cap_heap.validateReference(receiver, "java.lang.Throwable", nullable=False)

    def acceptsReceiver(self, model, actual, schema):
        return schema.assignable(actual, model.owner)


def objectEquals(state, receiver, other):
    """Сравнивает ссылки после выбора виртуальной реализации equals."""
    from .framework import AID

    state.cap_heap.validateReference(other)
    if receiver.type == AID.class_name_:
        return AID.equalsObject(state, receiver, other)
    return int(receiver == other)


class ObjectMethods(JavaCardAPI):
    """Метод Object.equals, включая унаследованные ссылки и вызовы super."""

    classes_ = (ClassMetadata("java.lang.Object", "", attrs=("PUBLIC",)),)

    def __init__(self):
        super().__init__()
        for token, name in enumerate(JAVA_CLASSES):
            self.bindEquals(JAVA_LANG, token, "java.lang." + name, inheritable=True)

    def bindEquals(self, package, token, owner, *, inheritable=False):
        for tag in (3, 4) if inheritable else (3,):
            self.bind(
                package,
                (token, tag, 0),
                owner,
                "equals",
                ("java.lang.Object",),
                "boolean",
                objectEquals,
            )

    def acceptsReceiver(self, model, actual, schema):
        return schema.assignable(actual, model.owner)
