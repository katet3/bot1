from archinfo.arch_soot import SootAddressTerminator

from ..errors import LoaderError
from .runtime.deletion import uninstall
from .runtime.execution import CardExecution
from .runtime.installation import Installation, aidBytes
from .runtime.lifecycle import AppletLifecycle
from .runtime.result import CommandFault, CommandRun
from .runtime.routing import CommandRouter, status
from .runtime.storage import CardStorage
from .runtime.transport import (
    Command,
    InvalidPacket,
    buildCommand,
    checkChannel,
    decodeChannel,
    encodeChannel,
    parseCommand,
)

__all__ = ["CommandFault", "CommandRun", "JavaCardSession"]


class JavaCardSession:
    """Управляет текущим путём. Выбор из нескольких результатов остаётся за сценарием."""

    def __init__(
        self, loaded, *, symbolic_random=False, isolate_instances=False, configuration=None
    ):
        self.execution_ = CardExecution(
            loaded,
            symbolic_random=symbolic_random,
            isolate_instances=isolate_instances,
            configuration=configuration,
        )
        self.lifecycle_ = AppletLifecycle(self.execution_)
        self.router_ = CommandRouter(self.execution_, self.lifecycle_)
        self.storage_ = CardStorage(self.execution_)
        self.state_ = None

    @property
    def loaded_(self):
        return self.execution_.loaded_

    @property
    def applets_(self):
        return self.execution_.applets_

    @property
    def isolate_instances_(self):
        return self.execution_.isolate_instances_

    @property
    def symbolic_random_(self):
        return self.execution_.symbolic_random_

    @property
    def aid_(self):
        if self.state_ is None:
            return next(iter(self.applets_)) if len(self.applets_) == 1 else None
        return self.selectedAid()

    @property
    def applet_(self):
        aid = self.aid_
        source = self.state_.javacard.installed_from_.get(aid) if self.state_ is not None else aid
        return self.applets_.get(source)

    @property
    def process_key_(self):
        if self.state_ is None or self.aid_ is None:
            return None
        return self.execution_.processKey(self.state_.javacard, self.aid_)

    def _state(self):
        if self.state_ is None:
            raise LoaderError("Run install before using the card")
        return self.state_

    def _publish(self, result):
        state = result.uniqueState()
        if state is not None:
            self._setState(state)
        return result

    def _setState(self, state):
        if (
            state.javacard.isolate_instances_ != self.isolate_instances_
            or state.javacard.symbolic_random_ != self.symbolic_random_
            or state.javacard.configuration_ != self.execution_.configuration_
        ):
            raise LoaderError("Incompatible card context configuration")
        self.state_ = state

    def availableAids(self):
        return tuple(self.applets_)

    def installedAids(self):
        return tuple(self.state_.javacard.registrations_) if self.state_ is not None else ()

    def channels(self):
        return dict(self._state().javacard.channels_)

    def selectedAid(self, channel=0):
        return self._state().javacard.channels_.get(checkChannel(channel))

    def install(
        self,
        applet_aid=None,
        *,
        instance_aid=None,
        parameters=b"",
        control_info=b"",
        select=None,
        max_steps=500,
    ):
        """Устанавливает экземпляр с переданными полями Li, Lc и La."""
        request = Installation.create(
            self.execution_, self.state_, applet_aid, instance_aid, parameters, control_info, select
        )
        result = request.execute(self.execution_, self.state_, max_steps)
        if request.select:
            result = self.lifecycle_.select(
                result.completed[0], request.aid, 0, max_steps, command=None
            )
        return self._publish(result)

    def uninstall(self, aid, *, max_steps=500):
        """Удаляет неактивный экземпляр по AID, сохраняя выбор на остальных каналах."""
        state = self._state().copy()
        return self._publish(uninstall(self.execution_, state, aidBytes(aid), max_steps))

    def select(self, aid, channel=0, *, max_steps=500):
        """Выбирает зарегистрированный экземпляр и передаёт ему SELECT FILE."""
        aid = aidBytes(aid)
        command = Command(encodeChannel(0, channel), 0xA4, 4, 0, aid)
        return self._publish(
            self.lifecycle_.select(self._state().copy(), aid, channel, max_steps, command)
        )

    def deselect(self, channel=0, *, max_steps=500):
        return self._publish(self.lifecycle_.deselect(self._state().copy(), channel, max_steps))

    def openChannel(self, channel=None, *, origin=0, max_steps=500):
        state = self._state()
        if checkChannel(origin) not in state.javacard.channels_:
            raise LoaderError("Origin channel is closed")
        number = self.lifecycle_.availableChannel(state.javacard, channel)
        result = self.lifecycle_.openChannel(state.copy(), number, origin, max_steps)
        end = result.uniqueState()
        if end is None:
            raise LoaderError("Channel selection did not complete uniquely")
        if not end.solver.is_true(end.javacard.status_ == 0x9000):
            raise LoaderError(
                f"Channel selection failed: {end.javacard.status_.concrete_value:04X}"
            )
        self._setState(end)
        return number

    def closeChannel(self, channel, *, origin=0, max_steps=500):
        return self._publish(
            self.lifecycle_.closeChannel(self._state().copy(), channel, origin, max_steps)
        )

    def reset(self):
        state = self._state().copy()
        card = state.javacard
        card.channels_ = {0: None}
        card.startOperation(None, 0)
        card.reset()
        self._setState(state)

    def prepareCommand(
        self,
        instruction_byte,
        p1=0,
        p2=0,
        data=b"",
        *,
        cla=0,
        selecting=False,
        receive_length=None,
        expected_length=None,
        extended=None,
        channel=None,
    ):
        state = self._state()
        command, number = buildCommand(
            cla, instruction_byte, p1, p2, data, channel, extended, expected_length, receive_length
        )
        return self.execution_.prepare(state, command, number, selecting=selecting)

    def transmit(
        self,
        instruction_byte,
        p1=0,
        p2=0,
        data=b"",
        *,
        cla=0,
        channel=None,
        extended=None,
        expected_length=None,
        receive_length=None,
        selecting=False,
        max_steps=500,
    ):
        state = self._state()
        command, _ = buildCommand(
            cla, instruction_byte, p1, p2, data, channel, extended, expected_length, receive_length
        )
        return self._publish(
            self.router_.transmit(state.copy(), command, channel, selecting, max_steps)
        )

    def transmitRaw(self, packet, *, max_steps=500):
        state = self._state().copy()
        try:
            command = parseCommand(packet)
        except InvalidPacket:
            channel = decodeChannel(packet[0]) if packet else 0
            return self._publish(status(state, channel, 0x6700))
        return self._publish(self.router_.transmit(state, command, None, False, max_steps))

    def run(self, state, *, max_steps=500):
        return self.execution_.run(state, max_steps=max_steps)

    def choose(self, completed_state):
        if completed_state.project is not self.loaded_.project or not completed_state.has_plugin(
            "javacard"
        ):
            raise LoaderError("State belongs to another session/project")

        if (
            not isinstance(completed_state.addr, SootAddressTerminator)
            or completed_state.javacard.status_ is None
        ):
            raise LoaderError("Choose only a completed command state")
        self._setState(completed_state.copy())

    def snapshot(self):
        return self.storage_.snapshot(self._state())

    def restore(self, snapshot):
        self._setState(self.storage_.restore(snapshot))

    def saveState(self, path):
        self.storage_.saveState(self._state(), path)

    def loadState(self, path):
        self._setState(self.storage_.loadState(path))
