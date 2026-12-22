from src.pysoot_adapter import ClassMetadata

from .framework import APDU, Applet, ISOException, JCSystem, Util
from .model import ClassBindings, JavaCardAPI

FRAMEWORK_CLASSES = (
    ClassMetadata(Applet.class_name_, "java.lang.Object", attrs=("PUBLIC", "ABSTRACT")),
    ClassMetadata(APDU.class_name_, "java.lang.Object", attrs=("PUBLIC", "FINAL")),
)


BYTE_RANGE = ("byte[]", "short", "byte")
ARRAY_RANGES = ("byte[]", "short", "byte[]", "short", "short")


def bindFramework(profile: JavaCardAPI, version: str) -> None:
    package = f"a0000000620101@{version}"
    applet = ClassBindings(profile, package, 3, Applet)
    applet.constructor(0)
    applet.virtual(2, Applet.register, BYTE_RANGE)
    applet.virtual(3, Applet.selectingApplet, returns="boolean")
    apdu = ClassBindings(profile, package, 10, APDU)
    apdu.virtual(1, APDU.getBuffer, returns="byte[]")
    apdu.virtual(6, APDU.setIncomingAndReceive, returns="short")
    apdu.virtual(8, APDU.setOutgoingAndSend, ("short", "short"))
    exception = ClassBindings(profile, package, 7, ISOException)
    exception.static(1, ISOException.throwIt, ("short",))


def bindSystem(profile: JavaCardAPI, version: str) -> None:
    package = f"a0000000620101@{version}"
    system = ClassBindings(profile, package, 8, JCSystem)
    system.static(1, JCSystem.beginTransaction)
    system.static(2, JCSystem.commitTransaction)
    system.static(18, JCSystem.requestObjectDeletion)
    utility = ClassBindings(profile, package, 16, Util)
    utility.static(1, Util.arrayCopy, ARRAY_RANGES, "short")
