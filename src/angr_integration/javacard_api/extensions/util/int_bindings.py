from ...model import ClassBindings
from ..profile import ExtensionAPI
from . import JCint

PACKAGE = "a00000006202080101@1.0"


def provider():
    api = ExtensionAPI(PACKAGE)
    api.declare(0, JCint, final=True)
    methods = ClassBindings(api, PACKAGE, 0, JCint)
    methods.static(0, JCint.makeInt, ("byte", "byte", "byte", "byte"), returns="int")
    methods.static(1, JCint.makeInt, ("short", "short"), returns="int")
    methods.static(2, JCint.getInt, ("byte[]", "short"), returns="int")
    methods.static(3, JCint.setInt, ("byte[]", "short", "int"), returns="short")
    methods.static(4, JCint.makeTransientIntArray, ("short", "byte"), returns="int[]")
    return api
