from angr import claripy

from ...errors import HeapError, LoaderError
from ..framework import APDU, Applet, JCSystem
from .configuration import CardConfiguration
from .context import EXTENDED_LENGTH, methodFor
from .result import CommandFault, CommandRun
from .transport import BUFFER_SIZE


class CardExecution:
    """Запускает методы одной программы на независимых состояниях карты."""

    def __init__(
        self, loaded, *, symbolic_random=False, isolate_instances=False, configuration=None
    ):
        if type(symbolic_random) is not bool or type(isolate_instances) is not bool:
            raise LoaderError("symbolic_random and isolate_instances must be booleans")
        if loaded.readiness.api_ is None:
            raise LoaderError("JavaCardSession requires an API registry or profile")
        applets = loaded.program.metadata.applets
        if not applets:
            raise LoaderError("No installable applet in this CAP")
        self.applets_ = {bytes.fromhex(applet.aid): applet for applet in applets}
        if len(applets) != len(self.applets_):
            raise LoaderError("Duplicate applet AID in CAP")
        self.symbolic_random_ = symbolic_random
        self.isolate_instances_ = isolate_instances
        self.loaded_ = loaded
        if configuration is not None and not isinstance(configuration, CardConfiguration):
            raise LoaderError("configuration must be a CardConfiguration")
        self.configuration_ = CardConfiguration() if configuration is None else configuration

    def contextFor(self, aid, source):
        applet = self.applets_[source]
        return aid if self.isolate_instances_ else applet.install_method_key.partition("@")[0]

    def baseState(self, key, previous):
        """Переносит в новый стек поля, состояние карты и ограничения выбранного пути."""
        base = self.loaded_.createHeapState(key)
        if previous is not None:
            base.register_plugin("cap_heap", previous.cap_heap.copy({}))
            base.register_plugin("javacard", previous.javacard.copy({}))
            base.solver.add(*previous.solver.constraints)
        base.javacard.configuration_ = self.configuration_
        base.javacard.symbolic_random_ = self.symbolic_random_
        base.javacard.isolate_instances_ = self.isolate_instances_
        return base

    def processKey(self, card, aid):
        receiver = card.registrations_[aid]
        schema = self.loaded_.readiness.heap_schema_
        if not schema.assignable(receiver.type, Applet.class_name_):
            raise LoaderError("Registered receiver must extend Applet")
        key = methodFor(schema, receiver, 7, (APDU.class_name_,), "void")
        if key is None:
            raise LoaderError("No bound process(APDU) method for the registered applet")
        return key

    def supportsExtended(self, card, aid):
        return self.loaded_.readiness.heap_schema_.assignable(
            card.registrations_[aid].type, EXTENDED_LENGTH
        )

    def prepare(self, previous, command, channel, *, selecting=False, reselecting=False):
        aid = previous.javacard.channels_.get(channel)
        if aid is None:
            raise LoaderError("No selected applet on this channel")
        if command.extended and not self.supportsExtended(previous.javacard, aid):
            raise LoaderError(
                "ExtendedLength is required for extended data or expected_length > 256"
            )
        key = self.processKey(previous.javacard, aid)
        base = self.baseState(key, previous)
        card, heap = base.javacard, base.cap_heap
        card.startOperation(None, channel)
        if card.apdu_ is None:
            card.apdu_ = heap.newObject(APDU.class_name_)
            card.buffer_ = heap.newArray("byte", BUFFER_SIZE)
            card.transient_events_[card.buffer_.allocation_id] = JCSystem.CLEAR_ON_RESET
            card.global_references_ |= {card.apdu_.allocation_id, card.buffer_.allocation_id}
        card.setOwner(aid)
        card.processing_ = True
        card.command_class_ = heap.normalize(command.cla, "byte")
        heap.clearArray(card.buffer_)
        heap.writeSlice(card.buffer_, 0, command.header())
        card.incoming_ = tuple(heap.normalize(value, "byte") for value in command.data)
        card.extended_ = command.extended
        card.data_offset_ = 7 if command.extended and command.data else 5
        count = len(command.data) if command.receive_length is None else command.receive_length
        card.receive_length_ = min(count, BUFFER_SIZE - card.data_offset_)
        card.expected_length_ = command.expected_length
        card.selecting_, card.reselecting_ = selecting, reselecting
        return self.loaded_.createCallState(
            key, [card.apdu_], receiver=card.registrations_[aid], base_state=base
        )

    @staticmethod
    def _finish(end):
        card = end.javacard
        if card.transaction_ is not None:
            card.abort()
            if card.exception_ is None:
                card.exception_ = "uncommitted_transaction"
                return HeapError(
                    "uncommitted_transaction",
                    "Applet returned with an open transaction; rolled back at the command boundary",
                )
        if (
            card.exception_ is None
            and card.outgoing_length_ is not None
            and len(card.response_) != card.outgoing_length_
        ):
            return HeapError("apdu_incomplete", "Incomplete APDU response")
        if card.status_ is None:
            card.status_ = claripy.BVV(0x9000, 16)
        card.finishProcessing()
        return None

    def run(self, state, *, max_steps=500):
        if type(max_steps) is not int or max_steps < 1:
            raise LoaderError("max_steps must be a positive integer")
        manager = self.loaded_.project.factory.simgr(state).run(n=max_steps)
        completed, errors = [], []
        for record in manager.errored:
            failed = getattr(record.error, "fault_state_", None) or record.state
            if failed.javacard.transaction_ is not None:
                failed.javacard.abort()
            errors.append(CommandFault(failed, record.error))
        for end in manager.deadended:
            error = self._finish(end)
            if error is None:
                completed.append(end)
            else:
                errors.append(CommandFault(end, error))
        return CommandRun(tuple(completed), tuple(errors), tuple(manager.active))
