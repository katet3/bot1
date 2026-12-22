from src.pysoot_adapter import ClassMetadata

from .framework import APDU, Applet, JCSystem, OwnerPIN, Util
from .framework_bindings import BYTE_RANGE
from .java_lang import ObjectMethods
from .model import ClassBindings, JavaCardAPI
from .runtime.context import APPLET_EVENT, MULTI_SELECTABLE


class PlatformAPI(JavaCardAPI):
    """Дополнительные методы платформы и объявления, реализуемые самим апплетом."""

    classes_ = (
        ClassMetadata(APPLET_EVENT, "java.lang.Object", attrs=("PUBLIC", "INTERFACE", "ABSTRACT")),
        ClassMetadata(JCSystem.class_name_, "java.lang.Object", attrs=("PUBLIC", "FINAL")),
        ClassMetadata(Util.class_name_, "java.lang.Object", attrs=("PUBLIC", "FINAL")),
        ClassMetadata(
            "javacard.framework.ISO7816",
            "java.lang.Object",
            attrs=("PUBLIC", "INTERFACE", "ABSTRACT"),
        ),
    )

    def __init__(self):
        super().__init__()
        for version in ("1.3", "1.5", "1.6"):
            package = f"a0000000620101@{version}"
            self._bindAPDU(package)
            self._bindSystem(package, version)
            ClassBindings(self, package, 3, Applet).static(1, Applet.install, BYTE_RANGE)
            self.bind(
                package, (3, 3, 7), Applet.class_name_, "process", (APDU.class_name_,), "void", None
            )
            self.bind(
                package, (17, 1, 0), MULTI_SELECTABLE, "select", ("boolean",), "boolean", None
            )
            self.bind(package, (17, 1, 1), MULTI_SELECTABLE, "deselect", ("boolean",), "void", None)
            self.bind(package, (18, 1, 0), APPLET_EVENT, "uninstall", (), "void", None)

    def _bindSystem(self, package, version):
        system = ClassBindings(self, package, 8, JCSystem)
        system.static(5, JCSystem.getMaxCommitCapacity, returns="short")
        system.static(8, JCSystem.getUnusedCommitCapacity, returns="short")
        system.static(9, JCSystem.getVersion, returns="short")
        system.static(16, JCSystem.getAvailableMemory, ("byte",), "short")
        if version != "1.3":
            system.static(21, JCSystem.makeGlobalArray, ("byte", "short"), "java.lang.Object")
            system.static(
                22,
                JCSystem.getAvailableMemoryInto,
                ("short[]", "short", "byte"),
                name="getAvailableMemory",
            )

    def _bindAPDU(self, package):
        apdu = ClassBindings(self, package, 10, APDU)
        apdu.static(0, APDU.getInBlockSize, returns="short")
        apdu.static(1, APDU.getOutBlockSize, returns="short")
        apdu.static(2, APDU.getProtocol, returns="byte")
        apdu.static(3, APDU.waitExtension)
        apdu.virtual(2, APDU.getNAD, returns="byte")
        apdu.virtual(10, APDU.setOutgoingNoChaining, returns="short")


def inheritedMethods(providers):
    """Сохраняет токены виртуальных методов при обращении через подкласс."""
    methods = ObjectMethods()
    classes = {}
    for provider in providers:
        for model in provider.models_.values():
            owner, kind, _ = model.key.rsplit(":", 2)
            if kind == "t1" or owner.startswith("a0000000620001@"):
                continue
            classes[owner] = model.owner
            class_token = int(owner.split(":c")[1])
            package = owner.partition(":")[0]
            if kind == "t3" and model.name in ("getReason", "setReason"):
                methods.bind(
                    package,
                    (class_token, 4, model.token),
                    model.owner,
                    model.name,
                    model.params,
                    model.returns,
                    model.handler,
                )
    for owner, name in classes.items():
        if name == "javacard.framework.AID":
            continue
        package, token = owner.split(":c")
        methods.bindEquals(
            package,
            int(token),
            name,
            inheritable=(
                name in (Applet.class_name_, OwnerPIN.class_name_) or name.endswith("Exception")
            ),
        )
    return methods
