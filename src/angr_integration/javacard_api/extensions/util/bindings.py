from ...model import ClassBindings
from ..profile import ExtensionAPI
from . import ArrayLogic, UtilException

PACKAGE = "a000000062020801@1.0"


def provider():
    api = ExtensionAPI(PACKAGE)
    api.declare(0, ArrayLogic, final=True)
    methods = ClassBindings(api, PACKAGE, 0, ArrayLogic)
    methods.static(
        0,
        ArrayLogic.arrayCopyRepack,
        ("java.lang.Object", "short", "short", "java.lang.Object", "short"),
        returns="short",
    )
    methods.static(
        1,
        ArrayLogic.arrayCopyRepackNonAtomic,
        ("java.lang.Object", "short", "short", "java.lang.Object", "short"),
        returns="short",
    )
    methods.static(
        2,
        ArrayLogic.arrayFillGenericNonAtomic,
        ("java.lang.Object", "short", "short", "java.lang.Object", "short"),
        returns="short",
    )
    methods.static(
        3,
        ArrayLogic.arrayCompareGeneric,
        ("java.lang.Object", "short", "java.lang.Object", "short", "short"),
        returns="byte",
    )
    methods.static(
        4,
        ArrayLogic.arrayFindGeneric,
        ("java.lang.Object", "short", "byte[]", "short"),
        returns="short",
    )
    api.declare(1, UtilException, parent="javacard.framework.CardRuntimeException")
    api._bindException(PACKAGE, 1, UtilException)
    return api
