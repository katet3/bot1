from ...model import ClassBindings
from ..profile import ExtensionAPI
from . import (
    BERTLV,
    BERTag,
    ConstructedBERTag,
    ConstructedBERTLV,
    PrimitiveBERTag,
    PrimitiveBERTLV,
    TLVException,
)

PACKAGE = "a000000062020803@1.0"


def provider():
    api = ExtensionAPI(PACKAGE)
    api.declare(0, BERTLV, abstract=True)
    methods = ClassBindings(api, PACKAGE, 0, BERTLV)
    methods.virtual(1, BERTLV.toBytes, ("byte[]", "short"), returns="short")
    methods.virtual(2, BERTLV.getTag, returns="javacardx.framework.tlv.BERTag")
    methods.virtual(3, BERTLV.getLength, returns="short")
    methods.virtual(4, BERTLV.size, returns="short")
    methods.virtual(5, BERTLV.init, ("byte[]", "short", "short"), returns="short")
    methods.constructor(0)
    methods.static(
        1,
        BERTLV.getInstance,
        ("byte[]", "short", "short"),
        returns="javacardx.framework.tlv.BERTLV",
    )
    methods.static(2, BERTLV.verifyFormat, ("byte[]", "short", "short"), returns="boolean")
    methods.static(
        3, BERTLV.copyTag, ("byte[]", "short", "byte[]", "short"), returns="short", name="getTag"
    )
    methods.static(4, BERTLV.encodedLength, ("byte[]", "short"), returns="short", name="getLength")
    api.declare(1, BERTag, abstract=True)
    methods = ClassBindings(api, PACKAGE, 1, BERTag)
    methods.virtual(1, BERTag.size, returns="byte")
    methods.virtual(2, BERTag.toBytes, ("byte[]", "short"), returns="short")
    methods.virtual(3, BERTag.tagNumber, returns="short")
    methods.virtual(4, BERTag.isConstructed, returns="boolean")
    methods.virtual(5, BERTag.tagClass, returns="byte")
    methods.virtual(6, BERTag.equals, ("javacardx.framework.tlv.BERTag",), returns="boolean")
    methods.virtual(7, BERTag.init, ("byte[]", "short"))
    methods.constructor(0)
    methods.static(
        1, BERTag.getInstance, ("byte[]", "short"), returns="javacardx.framework.tlv.BERTag"
    )
    methods.static(
        2,
        BERTag.writeTag,
        ("short", "boolean", "short", "byte[]", "short"),
        returns="short",
        name="toBytes",
    )
    methods.static(3, BERTag.encodedSize, ("byte[]", "short"), returns="byte", name="size")
    methods.static(4, BERTag.encodedNumber, ("byte[]", "short"), returns="short", name="tagNumber")
    methods.static(
        5, BERTag.encodedConstructed, ("byte[]", "short"), returns="boolean", name="isConstructed"
    )
    methods.static(6, BERTag.encodedClass, ("byte[]", "short"), returns="byte", name="tagClass")
    methods.static(7, BERTag.verifyFormat, ("byte[]", "short"), returns="boolean")
    api.declare(2, ConstructedBERTLV, parent="javacardx.framework.tlv.BERTLV", final=True)
    methods = ClassBindings(api, PACKAGE, 2, ConstructedBERTLV)
    methods.virtual(1, ConstructedBERTLV.toBytes, ("byte[]", "short"), returns="short")
    methods.virtual(2, ConstructedBERTLV.getTag, returns="javacardx.framework.tlv.BERTag")
    methods.virtual(3, ConstructedBERTLV.getLength, returns="short")
    methods.virtual(4, ConstructedBERTLV.size, returns="short")
    methods.virtual(5, ConstructedBERTLV.init, ("byte[]", "short", "short"), returns="short")
    methods.virtual(
        6,
        ConstructedBERTLV.initChild,
        ("javacardx.framework.tlv.ConstructedBERTag", "javacardx.framework.tlv.BERTLV"),
        returns="short",
        name="init",
    )
    methods.virtual(
        7,
        ConstructedBERTLV.initSequence,
        ("javacardx.framework.tlv.ConstructedBERTag", "byte[]", "short", "short"),
        returns="short",
        name="init",
    )
    methods.virtual(
        8, ConstructedBERTLV.append, ("javacardx.framework.tlv.BERTLV",), returns="short"
    )
    methods.virtual(
        9, ConstructedBERTLV.delete, ("javacardx.framework.tlv.BERTLV", "short"), returns="short"
    )
    methods.virtual(
        10,
        ConstructedBERTLV.find,
        ("javacardx.framework.tlv.BERTag",),
        returns="javacardx.framework.tlv.BERTLV",
    )
    methods.virtual(
        11,
        ConstructedBERTLV.findNext,
        ("javacardx.framework.tlv.BERTag", "javacardx.framework.tlv.BERTLV", "short"),
        returns="javacardx.framework.tlv.BERTLV",
    )
    methods.constructor(0, ("short",))
    methods.static(
        1,
        ConstructedBERTLV.appendBytes,
        ("byte[]", "short", "byte[]", "short"),
        returns="short",
        name="append",
    )
    methods.static(
        2,
        ConstructedBERTLV.findOffset,
        ("byte[]", "short", "byte[]", "short"),
        returns="short",
        name="find",
    )
    methods.static(
        3,
        ConstructedBERTLV.findNextOffset,
        ("byte[]", "short", "short", "byte[]", "short"),
        returns="short",
        name="findNext",
    )
    api.declare(3, ConstructedBERTag, parent="javacardx.framework.tlv.BERTag", final=True)
    methods = ClassBindings(api, PACKAGE, 3, ConstructedBERTag)
    methods.virtual(1, ConstructedBERTag.size, returns="byte")
    methods.virtual(2, ConstructedBERTag.toBytes, ("byte[]", "short"), returns="short")
    methods.virtual(3, ConstructedBERTag.tagNumber, returns="short")
    methods.virtual(4, ConstructedBERTag.isConstructed, returns="boolean")
    methods.virtual(5, ConstructedBERTag.tagClass, returns="byte")
    methods.virtual(
        6, ConstructedBERTag.equals, ("javacardx.framework.tlv.BERTag",), returns="boolean"
    )
    methods.virtual(7, ConstructedBERTag.init, ("byte[]", "short"))
    methods.virtual(8, ConstructedBERTag.initNumber, ("byte", "short"), name="init")
    methods.constructor(0)
    api.declare(4, PrimitiveBERTLV, parent="javacardx.framework.tlv.BERTLV")
    methods = ClassBindings(api, PACKAGE, 4, PrimitiveBERTLV)
    methods.virtual(1, PrimitiveBERTLV.toBytes, ("byte[]", "short"), returns="short")
    methods.virtual(2, PrimitiveBERTLV.getTag, returns="javacardx.framework.tlv.BERTag")
    methods.virtual(3, PrimitiveBERTLV.getLength, returns="short")
    methods.virtual(4, PrimitiveBERTLV.size, returns="short")
    methods.virtual(5, PrimitiveBERTLV.init, ("byte[]", "short", "short"), returns="short")
    methods.virtual(
        6,
        PrimitiveBERTLV.initValue,
        ("javacardx.framework.tlv.PrimitiveBERTag", "byte[]", "short", "short"),
        returns="short",
        name="init",
    )
    methods.virtual(7, PrimitiveBERTLV.appendValue, ("byte[]", "short", "short"), returns="short")
    methods.virtual(8, PrimitiveBERTLV.replaceValue, ("byte[]", "short", "short"), returns="short")
    methods.virtual(9, PrimitiveBERTLV.getValue, ("byte[]", "short"), returns="short")
    methods.constructor(0, ("short",))
    methods.static(1, PrimitiveBERTLV.getValueOffset, ("byte[]", "short"), returns="short")
    methods.static(
        2,
        PrimitiveBERTLV.writeTLV,
        ("byte[]", "short", "byte[]", "short", "short", "byte[]", "short"),
        returns="short",
        name="toBytes",
    )
    methods.static(
        3,
        PrimitiveBERTLV.appendBytes,
        ("byte[]", "short", "byte[]", "short", "short"),
        returns="short",
        name="appendValue",
    )
    api.declare(5, PrimitiveBERTag, parent="javacardx.framework.tlv.BERTag", final=True)
    methods = ClassBindings(api, PACKAGE, 5, PrimitiveBERTag)
    methods.virtual(1, PrimitiveBERTag.size, returns="byte")
    methods.virtual(2, PrimitiveBERTag.toBytes, ("byte[]", "short"), returns="short")
    methods.virtual(3, PrimitiveBERTag.tagNumber, returns="short")
    methods.virtual(4, PrimitiveBERTag.isConstructed, returns="boolean")
    methods.virtual(5, PrimitiveBERTag.tagClass, returns="byte")
    methods.virtual(
        6, PrimitiveBERTag.equals, ("javacardx.framework.tlv.BERTag",), returns="boolean"
    )
    methods.virtual(7, PrimitiveBERTag.init, ("byte[]", "short"))
    methods.virtual(8, PrimitiveBERTag.initNumber, ("byte", "short"), name="init")
    methods.constructor(0)
    api.declare(6, TLVException, parent="javacard.framework.CardRuntimeException")
    api._bindException(PACKAGE, 6, TLVException)
    return api
