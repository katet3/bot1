from archinfo.arch_soot import ArchSoot
from cle.backends.backend import Backend
from cle.backends.java.soot import Soot


class CAPSootBackend(Soot):
    def __init__(self, program, index, readiness, entry_key=None, *, max_array_length=4096):
        Backend.__init__(
            self, "cap2soot-memory", None, is_main_bin=True, has_memory=False, arch=ArchSoot()
        )
        self._classes = program.classes
        self._entry = index.entry(entry_key) if entry_key is not None else None
        self.os = "javavm"
        self.rebase_addr = None
        self.jni_support = False
        self.cap_index_ = index
        self.cap_readiness_ = readiness
        self.cap_api_ = readiness.api_
        self.cap_heap_schema_ = readiness.heap_schema_
        self.cap_max_array_length_ = max_array_length
