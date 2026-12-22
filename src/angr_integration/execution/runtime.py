from angr import SimState, claripy
from angr.engines import UberEngine
from angr.engines.soot.statements import SimSootStmt_Return, SimSootStmt_ReturnVoid
from angr.errors import SimEngineError
from angr.simos.javavm import SimJavaVM
from archinfo.arch_soot import (
    SootAddressDescriptor,
    SootAddressTerminator,
    SootArgument,
)

from ..errors import HeapError, LoaderError
from ..javacard_api import JavaCardState
from ..javacard_api.runtime.context import ShareableRequest, enterCall, leaveCall
from ..memory.heap import CAPHeap
from .exceptions import CALL_SITE, CAPMemoryError, dispatchException, dispatchFault
from .semantics import evaluate, translateStatement

__all__ = ["CAPMemoryError", "CAPSimOS", "CheckedSootEngine"]


class CAPSimOS(SimJavaVM):
    def state_blank(self, addr=None, **kwargs):
        """Create Java frames without desktop System.in/out or implicit applet init."""
        address = addr if addr is not None else self.project.entry
        if not isinstance(address, SootAddressDescriptor) or isinstance(
            address, SootAddressTerminator
        ):
            raise LoaderError("Choose a concrete CAP method before creating a state")
        self.project.loader.main_object.cap_index_.source(address)
        kwargs.setdefault("mode", self.project._default_analysis_mode)
        kwargs.setdefault("os_name", self.name)
        state = SimState(project=self.project, **kwargs)
        backend = self.project.loader.main_object
        state.register_plugin(
            "cap_heap", CAPHeap(backend.cap_heap_schema_, backend.cap_max_array_length_)
        )
        state.cap_heap.initializeStaticFields()
        if backend.cap_api_ is not None:
            state.register_plugin("javacard", JavaCardState())
        state.regs._ip = address
        state.regs._ip_binary = self.project.loader.main_object
        state.regs._invoke_return_target = None
        state.regs._invoke_return_variable = None
        state.memory.push_stack_frame()
        frame = state.callstack.copy()
        frame.ret_addr = SootAddressTerminator()
        state.callstack.push(frame)
        return state


class CheckedSootEngine(UberEngine):
    def process_successors(self, successors, **kwargs):
        address = self.state._ip
        if not isinstance(address, SootAddressDescriptor):
            raise SimEngineError("The CAP loader does not enable native/JNI execution")
        if not isinstance(address, SootAddressTerminator):
            backend = self.project.loader.main_object
            try:
                key = backend.cap_index_.keyForDescriptor(address.method)
                backend.cap_index_.source(address)
                backend.cap_readiness_.require(key)
            except LoaderError as exc:
                raise SimEngineError(str(exc)) from exc
        return super().process_successors(successors, **kwargs)

    def get_unconstrained_simprocedure(self):
        raise SimEngineError(f"Missing explicit method/API model: {self.state.addr.method}")

    @staticmethod
    def _location(state, statement):
        index = state.project.loader.main_object.cap_index_
        key = index.keyForDescriptor(state.addr.method)
        return index.by_label_[key, statement.label]

    def _invoke(self, state, successors, stmt_idx, statement, invoke):
        source = self._location(state, statement)
        called = state.copy()
        if invoke.target_.model is not None:
            api = state.project.loader.main_object.cap_api_
            try:
                result = api.invoke(called, invoke.target_.model, invoke.receiver_, invoke.values_)
                if isinstance(result, ShareableRequest):
                    backend = called.project.loader.main_object
                    backend.cap_readiness_.require(result.method_key)
                    method = backend.cap_index_.method(result.method_key)
                    args = (
                        SootArgument(result.receiver, method.class_name, is_this_ref=True),
                        SootArgument(result.client, method.params[0]),
                        SootArgument(result.parameter, method.params[1]),
                    )
                    ret_addr = self._get_next_linear_instruction(state, stmt_idx)
                    self.setup_callsite(called, args, ret_addr, getattr(invoke, "ret_var", None))
                    called.callstack.locals[CALL_SITE] = source
                    enterCall(called, result.receiver)
                    target = backend.cap_index_.entry(result.method_key)
                    successors.add_successor(called, target, claripy.true(), "Ijk_Call")
                    return True
                if invoke.target_.returns != "void":
                    result = called.cap_heap.normalize(result, invoke.target_.returns)
                    if invoke.ret_var is not None:
                        called.memory.store(invoke.ret_var, result)
            except HeapError as error:
                return dispatchFault(called, successors, source, error, before_call=state)
            target = self._get_next_linear_instruction(state, stmt_idx)
            successors.add_successor(called, target, claripy.true(), "Ijk_Boring")
            return True

        if not invoke.method.is_loaded or "NATIVE" in invoke.method.attrs:
            raise SimEngineError(f"Missing explicit method/API model: {invoke.method}")
        ret_addr = self._get_next_linear_instruction(state, stmt_idx)
        self.setup_callsite(called, invoke.args, ret_addr, getattr(invoke, "ret_var", None))
        called.callstack.locals[CALL_SITE] = source
        enterCall(called, invoke.receiver_)
        successors.add_successor(
            called, SootAddressDescriptor(invoke.method, 0, 0), claripy.true(), "Ijk_Call"
        )
        return True

    def _initialize(self, state, successors, statement):
        backend = state.project.loader.main_object
        plan = backend.cap_readiness_.initialization_
        if not plan.before_:
            return False
        source = self._location(state, statement)
        key = plan.pending(state.cap_heap, source)
        if key is None:
            return False
        called = state.copy()
        called.cap_heap.initializers_[called.cap_heap.contextKey(key)] = "running"
        self.setup_callsite(called, (), backend.cap_index_.address(source))
        called.callstack.locals[CALL_SITE] = source
        enterCall(called, None)
        successors.add_successor(called, backend.cap_index_.entry(key), claripy.true(), "Ijk_Call")
        return True

    def _handle_soot_stmt(self, state, successors, stmt_idx, stmt):
        try:
            if self._initialize(state, successors, stmt):
                return True
            if type(stmt).__name__ == "ThrowStmt":
                reference = evaluate(stmt.obj, state).expr
                return dispatchException(
                    state.copy(), successors, self._location(state, stmt), reference
                )
            translated = translateStatement(stmt, state)
            if translated is None:
                raise SimEngineError(f"Unsupported statement {type(stmt).__name__}")
            if translated.has_invoke_target:
                return self._invoke(state, successors, stmt_idx, stmt, translated.invoke_expr)
            if translated.has_jump_targets:
                for target, condition in translated.jmp_targets_with_conditions:
                    destination = (
                        target
                        if target is not None
                        else self._get_next_linear_instruction(state, stmt_idx)
                    )
                    successors.add_successor(state.copy(), destination, condition, "Ijk_Boring")
                return True
            if isinstance(translated, (SimSootStmt_Return, SimSootStmt_ReturnVoid)):
                if state.addr.method.name == "<clinit>":
                    key = self._location(state, stmt).method_key
                    state.cap_heap.initializers_[state.cap_heap.contextKey(key)] = "done"
                leaveCall(state)
                self._add_return_exit(state, successors, translated.return_value)
                return True
            return False
        except HeapError as exc:
            return dispatchFault(state.copy(), successors, self._location(state, stmt), exc)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise SimEngineError(f"{state.addr.method}, Unit {stmt.label}: {exc}") from exc
