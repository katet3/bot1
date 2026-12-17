from src.pysoot_adapter import ClassMetadata

from .javacard_api import FRAMEWORK_PACKAGE, APIModel, Name1API


class SymDemoAPI(Name1API):
    name_ = "symdemo-fw16-subset-v1"
    classes_ = (
        ClassMetadata(FRAMEWORK_PACKAGE + "Applet", "java.lang.Object", attrs=("PUBLIC", "ABSTRACT")),
        ClassMetadata(FRAMEWORK_PACKAGE + "APDU", "java.lang.Object", attrs=("PUBLIC", "FINAL")),
    )

    def __init__(self):
        bindings = (
            (3, 6, 0, "Applet", "<init>", (), "void", False, "appletInit"),
            (3, 3, 2, "Applet", "register", ("byte[]", "short", "byte"), "void", False, "register"),
            (3, 3, 3, "Applet", "selectingApplet", (), "boolean", False, "selecting"),
            (10, 3, 1, "APDU", "getBuffer", (), "byte[]", False, "getBuffer"),
            (10, 3, 6, "APDU", "setIncomingAndReceive", (), "short", False, "receive"),
            (10, 3, 8, "APDU", "setOutgoingAndSend", ("short", "short"), "void", False, "send"),
            (7, 6, 1, "ISOException", "throwIt", ("short",), "void", True, "throwIso"),
        )
        self.models_ = {}
        for class_token, tag, token, owner, name, params, returns, static, handler in bindings:
            key = f"a0000000620101@1.6:c{class_token}:t{tag}:m{token}"
            self.models_[key] = APIModel(
                key,
                FRAMEWORK_PACKAGE + owner,
                name,
                params,
                returns,
                static,
                handler,
                None if static or name == "<init>" else token,
            )
