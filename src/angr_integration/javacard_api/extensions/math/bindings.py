from ...model import ClassBindings
from ..profile import ExtensionAPI
from . import BCDUtil, BigNumber, ParityBit

PACKAGE = "a000000062020802@1.0"


def provider():
    api = ExtensionAPI(PACKAGE)
    api.declare(0, BCDUtil, final=True)
    methods = ClassBindings(api, PACKAGE, 0, BCDUtil)
    methods.constructor(0)
    methods.static(1, BCDUtil.getMaxBytesSupported, returns="short")
    methods.static(
        2, BCDUtil.convertToHex, ("byte[]", "short", "short", "byte[]", "short"), returns="short"
    )
    methods.static(
        3, BCDUtil.convertToBCD, ("byte[]", "short", "short", "byte[]", "short"), returns="short"
    )
    methods.static(4, BCDUtil.isBCDFormat, ("byte[]", "short", "short"), returns="boolean")
    api.declare(1, BigNumber, final=True)
    methods = ClassBindings(api, PACKAGE, 1, BigNumber)
    methods.virtual(1, BigNumber.setMaximum, ("byte[]", "short", "short", "byte"))
    methods.virtual(2, BigNumber.init, ("byte[]", "short", "short", "byte"))
    methods.virtual(3, BigNumber.add, ("byte[]", "short", "short", "byte"))
    methods.virtual(4, BigNumber.subtract, ("byte[]", "short", "short", "byte"))
    methods.virtual(5, BigNumber.multiply, ("byte[]", "short", "short", "byte"))
    methods.virtual(6, BigNumber.compareTo, ("javacardx.framework.math.BigNumber",), returns="byte")
    methods.virtual(
        7,
        BigNumber.compareBytes,
        ("byte[]", "short", "short", "byte"),
        returns="byte",
        name="compareTo",
    )
    methods.virtual(8, BigNumber.toBytes, ("byte[]", "short", "short", "byte"))
    methods.virtual(9, BigNumber.getByteLength, ("byte",), returns="short")
    methods.virtual(10, BigNumber.reset)
    methods.constructor(0, ("short",))
    methods.static(1, BigNumber.getMaxBytesSupported, returns="short")
    api.declare(2, ParityBit, final=True)
    methods = ClassBindings(api, PACKAGE, 2, ParityBit)
    methods.constructor(0)
    methods.static(1, ParityBit.set, ("byte[]", "short", "short", "boolean"))
    return api
