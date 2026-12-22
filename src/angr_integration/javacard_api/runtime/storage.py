import json
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile

from archinfo.arch_soot import SootAddressTerminator

from ...errors import LoaderError
from ..globalplatform.gp_system import validApplicationState
from .codec import decode, encode
from .configuration import CardConfiguration
from .installation import aidBytes
from .transport import checkChannel

SCHEMA = "cap2soot.card/2"
PREVIOUS_SCHEMA = "cap2soot.card/1"
EXCLUDED = {"state", "schema_", "max_array_length_", "configuration_"}
NEW_CARD_FIELDS = {
    "wait_extensions_",
    "no_chaining_",
    "commit_entries_",
    "numbers_",
    "application_states_",
    "tags_",
    "tlvs_",
    "extension_snapshot_",
}


@dataclass(frozen=True)
class CardSnapshot:
    state: object
    isolate_instances: bool
    symbolic_random: bool


def attributes(plugin):
    return {name: value for name, value in vars(plugin).items() if name not in EXCLUDED}


def checksum(data):
    payload = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    return sha256(payload).hexdigest()


class CardStorage:
    def __init__(self, execution):
        self.execution_ = execution

    @staticmethod
    def _boundary(state):
        card = state.javacard
        if (
            card.transaction_ is not None
            or card.installing_
            or card.processing_
            or not isinstance(state.addr, SootAddressTerminator)
        ):
            raise LoaderError("Card state can only be saved between completed commands")

    def snapshot(self, state):
        self._boundary(state)
        return CardSnapshot(
            state.copy(), self.execution_.isolate_instances_, self.execution_.symbolic_random_
        )

    def restore(self, snapshot):
        if (
            not isinstance(snapshot, CardSnapshot)
            or snapshot.state.project is not self.execution_.loaded_.project
        ):
            raise LoaderError("Snapshot requires the same loaded project")
        if (snapshot.isolate_instances, snapshot.symbolic_random) != (
            self.execution_.isolate_instances_,
            self.execution_.symbolic_random_,
        ):
            raise LoaderError("Incompatible card options")
        self._boundary(snapshot.state)
        return snapshot.state.copy()

    def _identity(self, *, previous=False):
        loaded = self.execution_.loaded_
        api = loaded.readiness.api_
        models = api.models_
        if previous:
            from ..profiles import legacyProviders
            from ..registry import JavaCardRegistry

            if isinstance(api, JavaCardRegistry):
                models = models.keys() & JavaCardRegistry(legacyProviders()).models_.keys()
        identity = {
            "program": loaded.program.toDict(),
            "api": sorted(models),
            "isolate_instances": self.execution_.isolate_instances_,
            "symbolic_random": self.execution_.symbolic_random_,
            "max_array_length": loaded.project.loader.main_object.cap_max_array_length_,
        }
        if not previous:
            identity["configuration"] = asdict(self.execution_.configuration_)
            identity["api"] = [
                (
                    key,
                    model.owner,
                    model.name,
                    model.params,
                    model.returns,
                    model.static,
                    model.handler is not None,
                )
                for key, model in sorted(api.models_.items())
            ]
        return checksum(identity)

    def saveState(self, state, path):
        """Атомарно записывает конкретное состояние карты без стека выполнения."""
        self._boundary(state)
        if any(condition.symbolic for condition in state.solver.constraints):
            raise LoaderError("Use snapshot() for symbolic path constraints")
        payload = {
            "schema": SCHEMA,
            "project": self._identity(),
            "card": encode(attributes(state.javacard)),
            "heap": encode(attributes(state.cap_heap)),
        }
        payload["checksum"] = checksum(payload)
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with NamedTemporaryFile(dir=path.parent, delete=False) as handle:
            pending = Path(handle.name)
        try:
            pending.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")
            pending.replace(path)
        finally:
            pending.unlink(missing_ok=True)

    def _validateState(self, state):
        card, heap = state.javacard, state.cap_heap
        self._boundary(state)
        if card.commit_entries_ or "running" in heap.initializers_.values():
            raise LoaderError("Incomplete card state")
        self._validateRegistrations(card, heap)
        self._validateChannels(card)
        self._validateHeap(card, heap)

    def _validateRegistrations(self, card, heap):
        if set(card.registrations_) != set(card.installed_from_) or set(card.contexts_) != set(
            card.registrations_
        ):
            raise LoaderError("Invalid card registrations")
        if any(
            aid not in card.registrations_ or not validApplicationState(value)
            for aid, value in card.application_states_.items()
        ):
            raise LoaderError("Invalid application state")
        for aid, receiver in card.registrations_.items():
            context = self.execution_.contextFor(aidBytes(aid), card.installed_from_[aid])
            if card.contexts_[aid] != context or card.owners_.get(receiver.allocation_id) != aid:
                raise LoaderError("Invalid applet ownership")
            heap.validateReference(receiver, nullable=False)
            self.execution_.processKey(card, aid)

    @staticmethod
    def _validateChannels(card):
        if 0 not in card.channels_:
            raise LoaderError("Missing basic channel")
        for channel, aid in card.channels_.items():
            checkChannel(channel)
            if aid is not None and aid not in card.registrations_:
                raise LoaderError("Unknown selected applet")

    @staticmethod
    def _validateHeap(card, heap):
        for identifier, owner in card.owners_.items():
            if identifier not in heap.references_ or owner not in card.registrations_:
                raise LoaderError("Unknown owner or allocation")
        for identifier, array in heap.arrays_.items():
            reference = heap.references_[identifier]
            if (
                len(array.values) > heap.max_array_length_
                or reference.type != array.element_type + "[]"
            ):
                raise LoaderError("Invalid saved array")

    def loadState(self, path):
        """Проверяет версию, программу и связи до замены состояния сессии."""
        try:
            payload = json.loads(Path(path).read_text(encoding="utf-8"))
            previous = payload["schema"] == PREVIOUS_SCHEMA
            if payload.pop("checksum") != checksum(payload) or not (
                previous or payload["schema"] == SCHEMA
            ):
                raise LoaderError("Invalid card state checksum or schema")
            if previous and self.execution_.configuration_ != CardConfiguration():
                raise LoaderError("Legacy card state requires the default configuration")
            if payload["project"] != self._identity(previous=previous):
                raise LoaderError("Card state belongs to another program or configuration")
            state = self.execution_.loaded_.createHeapState(
                next(iter(self.execution_.applets_.values())).install_method_key
            )
            state.javacard.configuration_ = self.execution_.configuration_
            for name, plugin in (("card", state.javacard), ("heap", state.cap_heap)):
                values = decode(payload[name])
                expected = attributes(plugin).keys()
                if previous and name == "card":
                    expected = expected - NEW_CARD_FIELDS
                if not isinstance(values, dict) or values.keys() != expected:
                    raise LoaderError("Unknown card state fields")
                for field, value in values.items():
                    setattr(plugin, field, value)
            state.regs._ip = SootAddressTerminator()
            self._validateState(state)
        except LoaderError:
            raise
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            IndexError,
            RecursionError,
        ) as error:
            raise LoaderError("Invalid card state file") from error
        return state
