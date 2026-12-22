from ...model import ClassBindings
from ..profile import ExtensionAPI
from . import StringException, StringUtil

PACKAGE = "a000000062020804@1.0"


def provider():
    api = ExtensionAPI(PACKAGE)
    api.declare(0, StringException, parent="javacard.framework.CardRuntimeException")
    api._bindException(PACKAGE, 0, StringException)
    api.declare(1, StringUtil, final=True)
    methods = ClassBindings(api, PACKAGE, 1, StringUtil)
    methods.static(0, StringUtil.codePointCount, ("byte[]", "short", "short"), returns="short")
    methods.static(
        1,
        StringUtil.codePointAt,
        ("byte[]", "short", "short", "short", "byte[]", "short"),
        returns="short",
    )
    methods.static(
        2,
        StringUtil.codePointBefore,
        ("byte[]", "short", "short", "short", "byte[]", "short"),
        returns="short",
    )
    methods.static(
        3,
        StringUtil.offsetByCodePoints,
        ("byte[]", "short", "short", "short", "short"),
        returns="short",
    )
    methods.static(
        4,
        StringUtil.compare,
        ("boolean", "byte[]", "short", "short", "byte[]", "short", "short"),
        returns="short",
    )
    methods.static(
        5,
        StringUtil.indexOf,
        ("byte[]", "short", "short", "byte[]", "short", "short"),
        returns="short",
    )
    methods.static(
        6,
        StringUtil.replace,
        (
            "byte[]",
            "short",
            "short",
            "byte[]",
            "short",
            "short",
            "byte[]",
            "short",
            "short",
            "byte[]",
            "short",
        ),
        returns="short",
    )
    methods.static(
        7, StringUtil.toLowerCase, ("byte[]", "short", "short", "byte[]", "short"), returns="short"
    )
    methods.static(
        8, StringUtil.toUpperCase, ("byte[]", "short", "short", "byte[]", "short"), returns="short"
    )
    methods.static(
        9, StringUtil.trim, ("byte[]", "short", "short", "byte[]", "short"), returns="short"
    )
    methods.static(
        10,
        StringUtil.valueOfBoolean,
        ("boolean", "byte[]", "short"),
        returns="short",
        name="valueOf",
    )
    methods.static(11, StringUtil.parseBoolean, ("byte[]", "short", "short"), returns="boolean")
    methods.static(
        12, StringUtil.valueOfShort, ("short", "byte[]", "short"), returns="short", name="valueOf"
    )
    methods.static(13, StringUtil.parseShortInteger, ("byte[]", "short", "short"), returns="short")
    methods.static(
        14, StringUtil.valueOfLong, ("short[]", "byte[]", "short"), returns="short", name="valueOf"
    )
    methods.static(
        15,
        StringUtil.parseLongInteger,
        ("byte[]", "short", "short", "short[]", "short"),
        returns="short",
    )
    methods.static(
        16,
        StringUtil.convertTo,
        ("byte[]", "short", "short", "byte[]", "short", "byte"),
        returns="short",
    )
    methods.static(
        17,
        StringUtil.convertFrom,
        ("byte[]", "short", "short", "byte[]", "short", "byte"),
        returns="short",
    )
    methods.static(18, StringUtil.check, ("byte[]", "short", "short"), returns="boolean")
    methods.static(
        19,
        StringUtil.startsWith,
        ("byte[]", "short", "short", "byte[]", "short", "short", "short"),
        returns="boolean",
    )
    methods.static(
        20,
        StringUtil.endsWith,
        ("byte[]", "short", "short", "byte[]", "short", "short", "short"),
        returns="boolean",
    )
    methods.static(
        21,
        StringUtil.substring,
        ("byte[]", "short", "short", "short", "short", "byte[]", "short"),
        returns="short",
    )
    return api
