from ...errors import LoaderError
from .context import MULTI_SELECTABLE, selectionMethod
from .result import CommandRun, combine, continueWith, feasibleBranches, statusResult
from .transport import CHANNEL_COUNT, checkChannel


class AppletLifecycle:
    """Управляет выбором апплетов и их вызовами при смене каналов."""

    def __init__(self, execution):
        self.execution_ = execution

    def _callback(self, state, aid, selecting, multiple, already_active, max_steps):
        receiver = state.javacard.registrations_[aid]
        key = selectionMethod(
            state.cap_heap.schema_, receiver, selecting=selecting, multiple=multiple
        )
        if key is None:
            return statusResult(state, 0x9000)
        base = self.execution_.baseState(key, state)
        arguments = (int(already_active),) if multiple else ()
        entry = self.execution_.loaded_.createCallState(
            key, arguments, receiver=receiver, base_state=base
        )
        result = self.execution_.run(entry, max_steps=max_steps)
        outcomes = [CommandRun((), (), result.active)]
        for fault in result.errored:
            if (
                getattr(fault.error, "exception_class_", None)
                or getattr(fault.error, "code", None) == "uncommitted_transaction"
            ):
                outcomes.append(statusResult(fault.state, 0x6999 if selecting else 0x9000))
            else:
                outcomes.append(CommandRun((), (fault,), ()))
        for end in result.completed:
            if not selecting or end.javacard.exception_:
                outcomes.append(statusResult(end, 0x6999 if selecting else 0x9000))
                continue
            accepted = end.regs.invoke_return_value != 0
            cases = ((accepted, 0x9000), (~accepted, 0x6999))
            outcomes.extend(
                statusResult(branch, status) for branch, status in feasibleBranches(end, cases)
            )
        return combine(outcomes)

    @staticmethod
    def _others(card, channel, aid):
        return {
            other
            for number, other in card.channels_.items()
            if number != channel and other and card.contexts_[other] == card.contexts_[aid]
        }

    def deselect(self, state, channel, max_steps, *, origin=None, reselecting=False):
        card = state.javacard
        if checkChannel(channel) not in card.channels_:
            raise LoaderError("Channel is closed")
        aid = card.channels_[channel]
        card.startOperation(aid, channel, origin)
        if aid is None:
            return statusResult(state, 0x9000)
        others = self._others(card, channel, aid)
        card.reselecting_ = reselecting
        result = self._callback(state, aid, False, bool(others), aid in others, max_steps)
        for end in result.completed:
            end.javacard.releaseChannel(channel, clear_context=not others)
        return result

    def select(self, state, aid, channel, max_steps, command, *, origin=None):
        card = state.javacard
        previous = card.channels_.setdefault(channel, None)
        card.startOperation(previous, channel, origin)
        if aid not in card.registrations_:
            return statusResult(state, 0x6A82)
        others = self._others(card, channel, aid)
        if others and not state.cap_heap.schema_.assignable(
            card.registrations_[aid].type, MULTI_SELECTABLE
        ):
            return statusResult(state, 0x6985)

        def activate(end):
            current = end.javacard
            current.channels_[channel] = aid
            current.startOperation(aid, channel, origin)
            current.reselecting_ = previous == aid
            result = self._callback(end, aid, True, bool(others), aid in others, max_steps)
            return continueWith(result, finish)

        def finish(end):
            current = end.javacard
            if end.solver.is_true(current.status_ != 0x9000):
                current.releaseChannel(channel, clear_context=not others)
                return statusResult(end, 0x6999)
            if command is None:
                current.reselecting_ = False
                return statusResult(end, 0x9000)
            prepared = self.execution_.prepare(
                end, command, channel, selecting=True, reselecting=previous == aid
            )
            return self.execution_.run(prepared, max_steps=max_steps)

        dropped = self.deselect(
            state, channel, max_steps, origin=origin, reselecting=previous == aid
        )
        return continueWith(dropped, activate)

    @staticmethod
    def availableChannel(card, channel):
        opened = card.channels_
        if channel is None:
            channel = next(
                (value for value in range(1, CHANNEL_COUNT) if value not in opened), None
            )
            if channel is None:
                raise LoaderError("No free logical channel")
        if checkChannel(channel) in opened:
            raise LoaderError("Channel already open")
        return channel

    def openChannel(self, state, number, origin, max_steps, *, report_number=False):
        card = state.javacard
        card.channels_[number] = None
        response = bytes([number]) if report_number else b""
        aid = card.channels_[origin]
        if not origin or not aid:
            card.startOperation(aid, origin)
            return statusResult(state, 0x9000, response)
        result = self.select(state, aid, number, max_steps, None, origin=origin)

        def finish(end):
            current = end.javacard
            if end.solver.is_true(current.status_ != 0x9000):
                status = current.status_.concrete_value
                del current.channels_[number]
                current.startOperation(aid, origin)
                return statusResult(end, status)
            return statusResult(end, 0x9000, response)

        return continueWith(result, finish)

    def closeChannel(self, state, channel, origin, max_steps):
        if checkChannel(channel) == 0:
            raise LoaderError("Cannot close basic channel")
        opened = state.javacard.channels_
        if channel not in opened or checkChannel(origin) not in opened:
            raise LoaderError("Channel is closed")
        result = self.deselect(state, channel, max_steps, origin=origin)
        for end in result.completed:
            del end.javacard.channels_[channel]
        return result
