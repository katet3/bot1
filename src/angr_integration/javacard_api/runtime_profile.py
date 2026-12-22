from src.pysoot_adapter import ClassMetadata

from .framework import AID, APDU, Applet, JCSystem
from .model import ClassBindings, JavaCardAPI
from .runtime.context import EXTENDED_LENGTH, MULTI_SELECTABLE, SHAREABLE


class CardRuntimeAPI(JavaCardAPI):
    """Точки входа среды выполнения для автоматического профиля."""

    classes_ = tuple(
        ClassMetadata(name, "java.lang.Object", attrs=("PUBLIC", "INTERFACE", "ABSTRACT"))
        for name in (EXTENDED_LENGTH, MULTI_SELECTABLE, SHAREABLE)
    )

    def __init__(self):
        super().__init__()
        for version in ("1.3", "1.5", "1.6"):
            package = f"a0000000620101@{version}"
            system = ClassBindings(self, package, 8, JCSystem)
            system.static(
                4, JCSystem.getAppletShareableInterfaceObject, (AID.class_name_, "byte"), SHAREABLE
            )
            system.static(6, JCSystem.getPreviousContextAID, returns=AID.class_name_)
            apdu = ClassBindings(self, package, 10, APDU)
            apdu.static(6, APDU.getCLAChannel, returns="byte")
            apdu.virtual(12, APDU.isCommandChainingCLA, returns="boolean")
            apdu.virtual(13, APDU.isSecureMessagingCLA, returns="boolean")
            apdu.virtual(14, APDU.isISOInterindustryCLA, returns="boolean")
            if version != "1.3":
                apdu.virtual(17, APDU.isValidCLA, returns="boolean")
                ClassBindings(self, package, 3, Applet).static(
                    2, Applet.reSelectingApplet, returns="boolean"
                )
            for tag in (3, 4):
                for token, handler, parameters, result in (
                    (4, Applet.deselect, (), "void"),
                    (5, Applet.getShareableInterfaceObject, (AID.class_name_, "byte"), SHAREABLE),
                    (6, Applet.select, (), "boolean"),
                ):
                    self.bind(
                        package,
                        (3, tag, token),
                        Applet.class_name_,
                        handler.__name__,
                        parameters,
                        result,
                        handler,
                    )
