from angr import claripy
from angr.errors import SimEngineError
from archinfo.arch_soot import SootAddressTerminator

from ..errors import HeapError
from ..javacard_api.framework import ISOException
from ..javacard_api.framework.java_card_exception import JavaCardException
from ..javacard_api.runtime.context import leaveCall
from ..javacard_api.values import integer

VM_EXCEPTIONS = {
    "arithmetic_error": "java.lang.ArithmeticException",
    "string_index": "java.lang.IndexOutOfBoundsException",
    "arithmetic_zero": "java.lang.ArithmeticException",
    "null_reference": "java.lang.NullPointerException",
    "array_bounds": "java.lang.ArrayIndexOutOfBoundsException",
    "negative_array_size": "java.lang.NegativeArraySizeException",
    "array_store": "java.lang.ArrayStoreException",
    "class_cast": "java.lang.ClassCastException",
    "context_access": "java.lang.SecurityException",
    "temporary_reference": "java.lang.SecurityException",
    "global_reference": "java.lang.SecurityException",
}
CALL_SITE = "cap.call_site"
CAUGHT_EXCEPTION = "cap.caught_exception"


class CAPMemoryError(SimEngineError):
    """Диагностика неперехваченного исключения или ошибки модели с адресом в CAP."""

    def __init__(self, error, source, state, *, reference=None, reason=None, trace=()):
        self.code, self.condition, self.source = error.code, error.condition, source
        self.exception_class_ = reference.type if reference is not None else None
        self.reason_ = reason
        self.trace_ = trace or (source,)
        self.fault_state_ = state
        super().__init__(
            f"{source.method_key}, Unit {source.unit_label}, CAP offset {source.cap_offset}: {error}"
        )


def caughtException(state, expected):
    """Передаёт объект исключения единственной входной операции обработчика."""
    reference = state.callstack.locals.pop(CAUGHT_EXCEPTION, None)
    if reference is None:
        raise HeapError("exception_handler", "Handler entered without a thrown object")
    return state.cap_heap.validateReference(reference, expected, nullable=False)


def dispatchException(state, successors, source, reference, error=None):
    """Ищет catch в текущем кадре и в инструкциях вызова внешних кадров."""
    index = state.project.loader.main_object.cap_index_
    state.cap_heap.validateReference(reference, nullable=False)
    hierarchy = state.cap_heap.schema_.exceptionHierarchy(reference.type)
    trace = []
    location = source
    while True:
        trace.append(location)
        handler = index.findHandler(location, hierarchy)
        if handler is not None:
            state.callstack.locals[CAUGHT_EXCEPTION] = reference
            successors.add_successor(state, handler, claripy.true(), "Ijk_Boring")
            return True

        if index.method(location.method_key).name == "<clinit>":
            state.cap_heap.initializers_[state.cap_heap.contextKey(location.method_key)] = "failed"
        leaveCall(state)
        frame = state.callstack
        state.callstack.pop()
        state.memory.pop_stack_frame()
        if isinstance(frame.ret_addr, SootAddressTerminator):
            break
        location = frame.locals[CALL_SITE]

    reason = None
    if state.has_plugin("javacard"):
        reason = state.javacard.exception_reasons_.get(reference.allocation_id)
        if ISOException.class_name_ in hierarchy and reason is not None:
            state.javacard.status_ = reason[15:0]
            state.javacard.exception_ = reference.type
            successors.add_successor(state, SootAddressTerminator(), claripy.true(), "Ijk_Exit")
            return True
        if reason is not None and not reason.symbolic:
            reason = integer(state, reason, "exception reason")
    if error is None:
        error = HeapError("uncaught_exception", f"Uncaught {reference.type}")
    raise CAPMemoryError(
        error, source, state, reference=reference, reason=reason, trace=tuple(trace)
    ) from error


def dispatchFault(state, successors, source, error, *, before_call=None):
    """Разделяет допустимые входы и ошибки Java, сохраняя ограничения каждого пути."""
    if isinstance(error, JavaCardException):
        exception_type = error.class_name_
    else:
        exception_type = VM_EXCEPTIONS.get(error.code)
    if exception_type is None:
        raise CAPMemoryError(error, source, state) from error

    condition = error.condition
    if condition is not None and state.solver.satisfiable(extra_constraints=[~condition]):
        original = state if before_call is None else before_call
        address = state.project.loader.main_object.cap_index_.address(source)
        for guard in (condition, ~condition):
            successors.add_successor(original.copy(), address, guard, "Ijk_Boring")
        return True

    reference = state.cap_heap.runtimeException(exception_type)
    if isinstance(error, JavaCardException):
        JavaCardException.initialize(state, reference, error.reason_)
    return dispatchException(state, successors, source, reference, error)
