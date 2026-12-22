from dataclasses import replace

from angr import claripy

from ...errors import LoaderError
from .result import combine, feasibleBranches, statusResult
from .transport import CHANNEL_COUNT, decodeChannel


def status(state, channel, code):
    card = state.javacard
    card.startOperation(card.channels_.get(channel), channel)
    return statusResult(state, code)


def matchingAids(data, registered):
    """Отделяет точные совпадения от ветви с незарегистрированным AID."""
    matches = []
    for aid in registered:
        if len(aid) == len(data):
            condition = claripy.And(*(item == byte for item, byte in zip(data, aid, strict=True)))
            matches.append((condition, aid))
    unmatched = claripy.Not(claripy.Or(*(condition for condition, _ in matches)))
    return [*matches, (unmatched, None)]


class CommandRouter:
    """Выбирает обработчик APDU, сохраняя независимые состояния путей."""

    def __init__(self, execution, lifecycle):
        self.execution_ = execution
        self.lifecycle_ = lifecycle

    def transmit(self, state, command, channel, selecting, max_steps):
        if type(command.cla) is int:
            return self._dispatch(state, command, decodeChannel(command.cla), selecting, max_steps)
        decoded = decodeChannel(command.cla)
        numbers = range(CHANNEL_COUNT) if channel is None else (channel,)
        cases = ((decoded == number, number) for number in numbers)
        return combine(
            self._dispatch(branch, command, number, selecting, max_steps)
            for branch, number in feasibleBranches(state, cases)
        )

    def _dispatch(self, state, command, channel, selecting, max_steps):
        if (
            selecting
            or type(command.instruction) is not int
            or command.instruction not in (0x70, 0xA4)
        ):
            return self._deliver(state, command, channel, selecting, max_steps)
        cla = command.cla
        plain = ((cla & 0xFC) == 0) | ((cla & 0xF0) == 0x40)
        system = ((cla & 0xF0) == 0) | ((cla & 0xD0) == 0x40)
        if type(cla) is int:
            return self._systemCommand(state, command, channel, max_steps, plain, system)
        cases = ((plain, (True, True)), (system & ~plain, (False, True)), (~system, (False, False)))
        return combine(
            self._systemCommand(branch, command, channel, max_steps, *flags)
            for branch, flags in feasibleBranches(state, cases)
        )

    def _systemCommand(self, state, command, channel, max_steps, plain, system):
        if command.instruction == 0xA4:
            if plain and command.selectsByName():
                return self._routeSelection(state, command, channel, max_steps)
            return self._deliver(state, command, channel, False, max_steps)
        if not system:
            return self._deliver(state, command, channel, False, max_steps)
        if not plain:
            return status(state, channel, 0x6882)
        if channel not in state.javacard.channels_:
            return status(state, channel, 0x6881)
        return self._manage(state, command, channel, max_steps)

    def _manage(self, state, command, channel, max_steps):
        p1, p2 = command.p1, command.p2
        opened = state.javacard.channels_
        if type(p1) is not int or type(p2) is not int:
            raise LoaderError("MANAGE CHANNEL needs concrete P1 and P2")
        if p1 not in (0, 0x80) or p2 >= CHANNEL_COUNT or (p1 == 0x80 and not p2):
            return status(state, channel, 0x6A81)
        if command.data or command.extended:
            return status(state, channel, 0x6700)
        if p1 == 0x80:
            if p2 not in opened:
                return status(state, channel, 0x6200)
            return self.lifecycle_.closeChannel(state, p2, channel, max_steps)
        if not p2 and command.expected_length != 1:
            return status(state, channel, 0x6C01)
        if p2 and p2 in opened:
            return status(state, channel, 0x6A86)
        if len(opened) == CHANNEL_COUNT:
            return status(state, channel, 0x6A81)
        number = self.lifecycle_.availableChannel(state.javacard, p2 or None)
        return self.lifecycle_.openChannel(state, number, channel, max_steps, report_number=not p2)

    def _routeSelection(self, state, command, channel, max_steps):
        registered = state.javacard.registrations_
        if all(type(item) is int for item in command.data):
            aid = bytes(command.data)
            return self._select(
                state, command, channel, aid if aid in registered else None, max_steps
            )
        cases = matchingAids(command.data, registered)
        return combine(
            self._select(branch, command, channel, aid, max_steps)
            for branch, aid in feasibleBranches(state, cases)
        )

    def _select(self, state, command, channel, aid, max_steps):
        if aid is None:
            state.javacard.channels_.setdefault(channel, None)
            return self._deliver(state, command, channel, False, max_steps)
        if command.extended and not self.execution_.supportsExtended(state.javacard, aid):
            return status(state, channel, 0x6700)
        return self.lifecycle_.select(state, aid, channel, max_steps, replace(command, data=aid))

    def _deliver(self, state, command, channel, selecting, max_steps):
        card = state.javacard
        if channel not in card.channels_:
            return status(state, channel, 0x6881)
        aid = card.channels_[channel]
        if aid is None:
            return status(state, channel, 0x6999)
        if command.extended and not self.execution_.supportsExtended(card, aid):
            return status(state, channel, 0x6700)
        prepared = self.execution_.prepare(state, command, channel, selecting=selecting)
        return self.execution_.run(prepared, max_steps=max_steps)
