from dataclasses import dataclass

from angr import claripy

from .errors import HeapError, LoaderError
from .javacard_api import FRAMEWORK_PACKAGE, byteValues, integer


@dataclass(frozen=True)
class CommandFault:
    state: object
    error: Exception


@dataclass(frozen=True)
class CommandRun:
    completed: tuple
    errored: tuple
    active: tuple

    def summary(self):
        return {
            "completed": [
                {
                    "sw": f"{integer(completed_state, completed_state.javacard.status_, 'status', signed=False):04X}",
                    "response_hex": byteValues(
                        completed_state, completed_state.javacard.response_, "response"
                    )
                    .hex()
                    .upper(),
                    "exception": completed_state.javacard.exception_,
                }
                for completed_state in self.completed
            ],
            "errors": [
                {
                    "code": getattr(fault.error, "code", type(fault.error).__name__),
                    "message": str(fault.error),
                    "source": fault.error.source.toDict() if hasattr(fault.error, "source") else None,
                }
                for fault in self.errored
            ],
            "active_paths": len(self.active),
        }


class JavaCardSession:
    """One installed applet and one logical channel; no power-loss emulation."""

    def __init__(self, loaded):
        if loaded.readiness.api_ is None:
            raise LoaderError("JavaCardSession requires an explicit API profile")
        if len(loaded.program.metadata.applets) != 1:
            raise LoaderError("This harness requires exactly one CAP applet")
        self.loaded_ = loaded
        self.applet_ = loaded.program.metadata.applets[0]
        self.aid_ = bytes.fromhex(self.applet_.aid)
        self.state_ = None
        self.process_key_ = None

    def run(self, state, *, max_steps=500):
        if type(max_steps) is not int or max_steps < 1:
            raise LoaderError("max_steps must be a positive integer")
        manager = self.loaded_.project.factory.simgr(state).run(n=max_steps)
        completed, errors = [], list(manager.errored)
        for end in manager.deadended:
            if end.javacard.transaction_ is not None:
                end.javacard.abort()
                if end.javacard.exception_ is None:
                    end.javacard.exception_ = "uncommitted_transaction"
                    errors.append(
                        CommandFault(
                            end,
                            HeapError(
                                "uncommitted_transaction",
                                "Applet returned with an open transaction; rolled back at the command boundary",
                            ),
                        )
                    )
                    continue
            if end.javacard.status_ is None:
                end.javacard.status_ = claripy.BVV(0x9000, 16)
            completed.append(end)
        return CommandRun(tuple(completed), tuple(errors), tuple(manager.active))

    def install(self, *, max_steps=500):
        if self.state_ is not None:
            raise LoaderError("Applet is already installed in this session")
        base = self.loaded_.createHeapState(self.applet_.install_method_key)
        base.javacard.installing_ = True

        data = bytes([len(self.aid_)]) + self.aid_ + b"\x00\x00"
        array = base.cap_heap.newArray("byte", len(data))
        base.cap_heap.writeSlice(array, 0, data)
        state = self.loaded_.createCallState(
            self.applet_.install_method_key, [array, 0, len(data)], base_state=base
        )
        result = self.run(state, max_steps=max_steps)
        if result.errored or result.active or len(result.completed) != 1:
            raise LoaderError(f"Installation did not complete: {result.summary()}")
        end = result.completed[0]
        if end.javacard.exception_ or set(end.javacard.registrations_) != {self.aid_}:
            raise LoaderError("install failed or registered an unexpected AID")
        end.javacard.installing_ = False
        receiver = end.javacard.registrations_[self.aid_]
        self.process_key_ = self.loaded_.index.by_signature_.get(
            (receiver.type, "process", (FRAMEWORK_PACKAGE + "APDU",))
        )
        if self.process_key_ is None:
            raise LoaderError("No bound process(APDU) method for the registered applet")
        self.state_ = end
        return result

    @staticmethod
    def _byte(value):
        if type(value) is int and 0 <= value <= 255:
            return value
        if isinstance(value, claripy.ast.BV) and value.size() == 8:
            return value
        raise LoaderError("APDU bytes must be integers 0..255 or 8-bit bitvectors")

    def prepareCommand(
        self, instruction_byte, p1=0, p2=0, data=b"", *, cla=0, selecting=False, receive_length=None
    ):
        if self.state_ is None:
            raise LoaderError("Run install before preparing an APDU")
        data = tuple(self._byte(data_byte) for data_byte in data)
        if len(data) > 255:
            raise LoaderError("Only short APDUs with up to 255 incoming bytes are supported")
        count = len(data) if receive_length is None else receive_length
        if type(count) is not int or not 0 <= count <= len(data):
            raise LoaderError("receive_length must be between zero and the supplied data length")

        base = self.loaded_.createHeapState(self.process_key_)
        base.register_plugin("cap_heap", self.state_.cap_heap.copy({}))
        base.register_plugin("javacard", self.state_.javacard.copy({}))
        base.solver.add(*self.state_.solver.constraints)
        card, heap = base.javacard, base.cap_heap
        if card.apdu_ is None:
            card.apdu_ = heap.newObject(FRAMEWORK_PACKAGE + "APDU")
            card.buffer_ = heap.newArray("byte", 260)
            card.transient_arrays_ |= {card.buffer_.allocation_id}
            card.global_references_ |= {card.apdu_.allocation_id, card.buffer_.allocation_id}

        heap.writeSlice(card.buffer_, 0, (0,) * 260)
        heap.writeSlice(
            card.buffer_,
            0,
            [self._byte(header_byte) for header_byte in (cla, instruction_byte, p1, p2, len(data))],
        )
        card.incoming_ = tuple(heap.normalize(incoming_byte, "byte") for incoming_byte in data)
        card.receive_length_ = count
        card.selecting_ = bool(selecting)
        card.received_ = card.sent_ = False
        card.response_, card.events_ = (), ()
        card.status_ = card.exception_ = None
        receiver = card.registrations_[self.aid_]
        return self.loaded_.createCallState(
            self.process_key_, [card.apdu_], receiver=receiver, base_state=base
        )

    def transmit(self, instruction_byte, p1=0, p2=0, data=b"", *, max_steps=500, **kwargs):
        result = self.run(
            self.prepareCommand(instruction_byte, p1, p2, data, **kwargs), max_steps=max_steps
        )

        if len(result.completed) == 1 and not result.errored and not result.active:
            self.state_ = result.completed[0]
        return result

    def choose(self, completed_state):
        if completed_state.project is not self.loaded_.project or not completed_state.has_plugin(
            "javacard"
        ):
            raise LoaderError("State belongs to another session/project")
        from archinfo.arch_soot import SootAddressTerminator

        if (
            not isinstance(completed_state.addr, SootAddressTerminator)
            or completed_state.javacard.status_ is None
        ):
            raise LoaderError("Choose only a completed command state")
        self.state_ = completed_state.copy()
