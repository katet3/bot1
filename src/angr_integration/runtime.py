from angr import SimState, claripy
from angr.engines import UberEngine
from angr.engines.soot.statements import SimSootStmt_Return, SimSootStmt_ReturnVoid
from angr.errors import SimEngineError
from angr.simos.javavm import SimJavaVM
from archinfo.arch_soot import SootAddressDescriptor, SootAddressTerminator

from .errors import HeapError, LoaderError
from .heap import CAPHeap
from .javacard_api import ISOExit, JavaCardState
from .semantics import translateStatement


class CAPSimOS(SimJavaVM):
    def state_blank(self, addr=None, **kwargs):
        """Create Java frames without desktop System.in/out or implicit applet init."""
        address = addr if addr is not None else self.project.entry
        if not isinstance(address, SootAddressDescriptor) or isinstance(address, SootAddressTerminator):
            raise LoaderError("Choose a concrete CAP method before creating a state")
        self.project.loader.main_object.cap_index_.source(address)
        kwargs.setdefault("mode", self.project._default_analysis_mode)
        kwargs.setdefault("os_name", self.name)
        state = SimState(project=self.project, **kwargs)
        backend = self.project.loader.main_object
        state.register_plugin(
            "cap_heap", CAPHeap(backend.cap_heap_schema_, backend.cap_max_array_length_)
        )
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


class CAPMemoryError(SimEngineError):
    """Heap diagnostic with stable CAP source location in simgr.errored."""

    def __init__(self, error, source):
        self.code, self.condition, self.source = error.code, error.condition, source
        super().__init__(
            f"{source.method_key}, Unit {source.unit_label}, CAP offset {source.cap_offset}: {error}"
        )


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

    def _handle_soot_stmt(self, state, successors, stmt_idx, stmt):
        try:
            translated = translateStatement(stmt, state)
            if translated is None:
                raise SimEngineError(f"Unsupported statement {type(stmt).__name__}")
            if translated.has_invoke_target:
                invoke = translated.invoke_expr
                if invoke.target_.model is not None:
                    backend = state.project.loader.main_object
                    api_state = state.copy()
                    try:
                        result = backend.cap_api_.invoke(
                            api_state, invoke.target_.model, invoke.receiver_, invoke.values_
                        )
                    except ISOExit as exc:
                        api_state.javacard.status_ = exc.status
                        api_state.javacard.exception_ = "javacard.framework.ISOException"
                        successors.add_successor(
                            api_state, SootAddressTerminator(), claripy.true(), "Ijk_Exit"
                        )
                        return True
                    if invoke.target_.returns != "void":
                        result = api_state.cap_heap.normalize(result, invoke.target_.returns)
                        if invoke.ret_var is not None:
                            api_state.memory.store(invoke.ret_var, result)
                    successors.add_successor(
                        api_state,
                        self._get_next_linear_instruction(state, stmt_idx),
                        claripy.true(),
                        "Ijk_Boring",
                    )
                    return True
                if not invoke.method.is_loaded or "NATIVE" in invoke.method.attrs:
                    raise SimEngineError(f"Missing explicit method/API model: {invoke.method}")
                invoke_state = state.copy()
                ret_addr = self._get_next_linear_instruction(state, stmt_idx)
                self.setup_callsite(
                    invoke_state, invoke.args, ret_addr, getattr(invoke, "ret_var", None)
                )
                successors.add_successor(
                    invoke_state, SootAddressDescriptor(invoke.method, 0, 0), claripy.true(), "Ijk_Call"
                )
                return True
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
                self._add_return_exit(state, successors, translated.return_value)
                return True
            return False
        except HeapError as exc:
            index = self.project.loader.main_object.cap_index_
            key = index.keyForDescriptor(state.addr.method)
            raise CAPMemoryError(exc, index.source(index.atLabel(key, stmt.label))) from exc
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise SimEngineError(f"{state.addr.method}, Unit {stmt.label}: {exc}") from exc
