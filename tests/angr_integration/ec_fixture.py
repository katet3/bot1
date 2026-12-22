from src.angr_integration.javacard_api.security import ECKey, KeyPair
from src.angr_integration.javacard_api.security.ec_curves import NIST_CURVES
from tests.angr_integration.signature_fixture import SignatureFixture


class ECFixture(SignatureFixture):
    profile_ = "ec_test"

    def newPair(self, bits=256):
        pair = self.heap_.newObject(KeyPair.class_name_)
        KeyPair.initialize(self.state_, pair, KeyPair.ALG_EC_FP, bits)
        return pair

    def generatedKeys(self, bits=256):
        pair = self.newPair(bits)
        KeyPair.genKeyPair(self.state_, pair)
        return KeyPair.getPublic(self.state_, pair), KeyPair.getPrivate(self.state_, pair)

    def component(self, key, getter):
        array = self.array(bytes(136))
        count = getter(self.state_, key, array, 2)
        return self.read(array, count, 2)

    def loadDomain(self, key, bits=256, *, include_cofactor=True):
        domain = NIST_CURVES[bits]
        for setter, component in (
            (ECKey.setFieldFP, domain.field),
            (ECKey.setA, domain.coefficient_a),
            (ECKey.setB, domain.coefficient_b),
            (ECKey.setG, domain.generator),
            (ECKey.setR, domain.order),
        ):
            setter(self.state_, key, self.array(b"X" + component), 1, len(component))
        if include_cofactor:
            ECKey.setK(self.state_, key, domain.cofactor)
