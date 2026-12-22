from dataclasses import replace

from angr import claripy
from angr.errors import SimMergeError
from angr.state_plugins import SimStatePlugin

from .framework import JCSystem, TransactionException
from .runtime.configuration import CardConfiguration
from .runtime.resources import byteWidth


class JavaCardState(SimStatePlugin):
    def __init__(self):
        super().__init__()
        self.configuration_ = CardConfiguration()
        self.commit_entries_ = {}
        self.tags_ = {}
        self.tlvs_ = {}
        self.numbers_ = {}
        self.application_states_ = {}
        self.extension_snapshot_ = None
        self.installing_ = False
        self.install_aid_ = None
        self.install_registered_ = None
        self.registered_aids_ = {}
        self.installed_from_ = {}
        self.isolate_instances_ = False
        self.contexts_ = {}
        self.owners_ = {}
        self.channels_ = {0: None}
        self.aids_ = {}
        self.pins_ = {}
        self.pin_snapshot_ = None
        self.exception_reasons_ = {}
        self.constructed_ = frozenset()
        self.registrations_ = {}
        self.apdu_ = self.buffer_ = None
        self.startOperation(None, 0)
        self.keys_ = {}
        self.key_pairs_ = {}
        self.key_agreements_ = {}
        self.key_snapshot_ = None
        self.key_version_ = 0
        self.random_generators_ = {}
        self.symbolic_random_ = False
        self.digests_ = {}
        self.ciphers_ = {}
        self.checksums_ = {}
        self.signatures_ = {}
        self.deletion_requested_ = False
        self.transaction_ = None
        self.transient_events_ = {}
        self.global_references_ = frozenset()

    @SimStatePlugin.memo
    def copy(self, memo):
        result = JavaCardState()

        for name, value in self.__dict__.items():
            if name != "state":
                setattr(result, name, value.copy() if isinstance(value, dict) else value)
        return result

    def merge(self, others, merge_conditions, common_ancestor=None):
        raise SimMergeError("Java Card API state merging is not implemented")

    def widen(self, others):
        raise SimMergeError("Java Card API state widening is not implemented")

    def setOwner(self, aid):
        self.owner_aid_ = aid
        self.current_aid_ = self.registered_aids_.get(aid)

    def foreign(self, reference):
        owner = self.owners_.get(reference.allocation_id)
        return (
            owner is not None
            and self.owner_aid_ is not None
            and (self.contexts_[owner] != self.contexts_[self.owner_aid_])
        )

    def requireAccess(self, reference):
        if self.foreign(reference):
            from ..errors import HeapError

            raise HeapError("context_access", f"Access to {reference.type} from another context")

    def startOperation(self, aid, channel, origin=None):
        self.setOwner(aid)
        self.previous_aid_ = None
        self.channel_ = channel
        self.origin_channel_ = channel if origin is None else origin
        self.processing_ = self.selecting_ = self.reselecting_ = False
        self.command_class_ = None
        self.incoming_ = self.response_ = self.events_ = ()
        self.receive_length_ = self.received_count_ = 0
        self.outgoing_ = self.received_ = self.sent_ = False
        self.outgoing_length_ = self.status_ = self.exception_ = None
        self.no_chaining_ = False
        self.wait_extensions_ = 0
        self.extended_ = False
        self.data_offset_ = 5
        self.expected_length_ = 256
        self.active_ = any(self.channels_.values())

    def releaseChannel(self, channel, *, clear_context):
        aid = self.channels_[channel]
        self.channels_[channel] = None
        if clear_context:
            self.clearContext(aid)
        self.reselecting_ = False
        self.active_ = any(self.channels_.values())
        self.setOwner(None)

    def finishProcessing(self):
        if self.processing_:
            self.state.cap_heap.clearArray(self.buffer_)
            self.incoming_ = ()
            self.command_class_ = None
            self.processing_ = self.selecting_ = self.reselecting_ = False

    def event(self, name):
        self.events_ += (name,)

    def unusedCommitBytes(self):
        return self.configuration_.commit_bytes - sum(self.commit_entries_.values())

    def _reserve(self, extra):
        if not extra:
            return
        overflow = sum(extra.values()) > self.unusedCommitBytes()
        if isinstance(overflow, bool):
            if overflow:
                raise TransactionException(TransactionException.BUFFER_FULL)
        elif self.state.solver.satisfiable(extra_constraints=[overflow]):
            error = TransactionException(TransactionException.BUFFER_FULL)
            error.condition = overflow
            raise error
        self.commit_entries_.update(extra)

    def reserveField(self, key, kind):
        if self.transaction_ is not None and key not in self.commit_entries_:
            self._reserve({key: byteWidth(kind)})

    def reserveArray(self, identifier, positions, kind):
        """Повторная запись по тому же индексу не занимает дополнительной памяти."""
        if self.transaction_ is None or identifier in self.transient_events_:
            return
        width = byteWidth(kind)
        previous = [key[1] for key in self.commit_entries_ if key[0] == identifier]
        symbolic = [index for index in previous if isinstance(index, claripy.ast.BV)]
        extra = {}
        for position in positions:
            key = identifier, position
            if key in self.commit_entries_:
                continue
            candidates = previous if isinstance(position, claripy.ast.BV) else symbolic
            cost = width
            if candidates:
                repeated = claripy.Or(*(position == index for index in candidates))
                cost = claripy.If(repeated, claripy.BVV(0, 32), claripy.BVV(width, 32))
            extra[key] = cost
        self._reserve(extra)

    def begin(self):
        if self.transaction_ is not None:
            raise TransactionException(TransactionException.IN_PROGRESS)
        self.transaction_ = self.state.cap_heap.transactionSnapshot(self.transient_events_)
        self.extension_snapshot_ = (
            self.numbers_.copy(),
            self.tags_.copy(),
            self.tlvs_.copy(),
            self.application_states_.copy(),
        )
        self.pin_snapshot_ = self.pins_.copy()
        self.key_snapshot_ = {
            identifier: key
            for identifier, key in self.keys_.items()
            if key.clear_event == JCSystem.NOT_A_TRANSIENT_OBJECT
        }
        self.event("beginTransaction")

    def commit(self):
        if self.transaction_ is None:
            raise TransactionException(TransactionException.NOT_IN_PROGRESS)
        self.transaction_ = self.pin_snapshot_ = self.key_snapshot_ = None
        self.commit_entries_.clear()
        self.extension_snapshot_ = None
        self.event("commitTransaction")

    def abort(self):
        if self.transaction_ is None:
            raise TransactionException(TransactionException.NOT_IN_PROGRESS)
        self.state.cap_heap.restoreTransaction(self.transaction_)
        self.numbers_, self.tags_, self.tlvs_, self.application_states_ = (
            values.copy() for values in self.extension_snapshot_
        )
        self.extension_snapshot_ = None
        self.pins_ = self.pin_snapshot_
        self.keys_.update(self.key_snapshot_)
        self.transaction_ = self.pin_snapshot_ = self.key_snapshot_ = None
        self.commit_entries_.clear()
        self.event("abortTransaction")

    def storeKey(self, identifier, key, data):
        """Назначает новую версию даже после отката предыдущего изменения ключа."""
        self.key_version_ += 1
        self.keys_[identifier] = replace(key, data=data, version=self.key_version_)

    def deselect(self):
        if self.transaction_ is not None:
            self.abort()
        self._clearTransient(JCSystem.CLEAR_ON_DESELECT)
        self.active_ = False
        self.selecting_ = False
        self.event("clearTransientKeysOnDeselect")

    def clearContext(self, aid):
        self._clearTransient(JCSystem.CLEAR_ON_DESELECT, self.contexts_[aid])

    def _clearTransient(self, event, context=None):
        def matches(identifier):
            owner = self.owners_.get(identifier)
            return context is None or self.contexts_.get(owner) == context

        for identifier, key in self.keys_.items():
            if key.clear_event == event and matches(identifier):
                self.storeKey(identifier, key, None)
        heap = self.state.cap_heap
        for allocation_id, mode in self.transient_events_.items():
            if event == mode and matches(allocation_id):
                heap.clearArray(heap.references_[allocation_id])
        self.exception_reasons_ = dict.fromkeys(self.exception_reasons_, claripy.BVV(0, 32))

    def reset(self):
        self.deselect()
        self._clearTransient(JCSystem.CLEAR_ON_RESET)
        self.pins_ = {
            key: replace(pin, validated=claripy.false()) for key, pin in self.pins_.items()
        }
        self.digests_ = {key: value.reset() for key, value in self.digests_.items()}
        self.ciphers_ = {key: value.reset() for key, value in self.ciphers_.items()}
        self.checksums_ = {key: value.reset() for key, value in self.checksums_.items()}
        self.signatures_ = {key: value.reset() for key, value in self.signatures_.items()}
        self.event("reset")
