package ec_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.ECKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.Signature;

/* Тест подписей и согласования ключа на двух независимых парах P-256. */
public final class ECTest extends Applet {
    private static final byte ins_generate_ = 0x10;
    private static final byte ins_signing_point_ = 0x11;
    private static final byte ins_agreement_point_ = 0x12;
    private static final byte ins_clear_ = 0x13;
    private static final byte ins_domain_ = 0x14;
    private static final byte ins_sign_ = 0x20;
    private static final byte ins_verify_ = 0x21;
    private static final byte ins_sign_digest_ = 0x22;
    private static final byte ins_agree_ = 0x30;
    private static final short data_offset_ = ISO7816.OFFSET_CDATA;
    private static final short point_length_ = 65;
    private static final short digest_length_ = 32;

    private final KeyPair signing_pair_;
    private final KeyPair agreement_pair_;
    private final Signature signer_;
    private final KeyAgreement plain_agreement_;
    private final KeyAgreement hashed_agreement_;
    private final MessageDigest digest_;
    private final byte[] signature_;
    private final byte[] signature_length_;
    private final byte[] secret_;

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new ECTest();
    }

    private ECTest() {
        signing_pair_ = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
        agreement_pair_ = new KeyPair(KeyPair.ALG_EC_FP, KeyBuilder.LENGTH_EC_FP_256);
        signer_ = Signature.getInstance(Signature.ALG_ECDSA_SHA_256, false);
        plain_agreement_ = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH_PLAIN, false);
        hashed_agreement_ = KeyAgreement.getInstance(KeyAgreement.ALG_EC_SVDP_DH, false);
        digest_ = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        signature_ = JCSystem.makeTransientByteArray((short) 72, JCSystem.CLEAR_ON_DESELECT);
        signature_length_ = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
        secret_ = JCSystem.makeTransientByteArray(digest_length_, JCSystem.CLEAR_ON_DESELECT);
        register();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_CLA] != (byte) 0x80) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        byte instruction = buffer[ISO7816.OFFSET_INS];
        switch (instruction) {
            case ins_generate_:
                signing_pair_.genKeyPair();
                agreement_pair_.genKeyPair();
                signature_length_[0] = 0;
                return;
            case ins_clear_:
                signing_pair_.getPrivate().clearKey();
                signing_pair_.getPublic().clearKey();
                agreement_pair_.getPrivate().clearKey();
                agreement_pair_.getPublic().clearKey();
                signature_length_[0] = 0;
                return;
            case ins_signing_point_:
            case ins_agreement_point_:
            case ins_domain_:
                requireKeys();
                sendParameter(apdu, buffer, instruction);
                return;
            case ins_sign_:
            case ins_verify_:
            case ins_sign_digest_:
                requireKeys();
                processSignature(apdu, buffer, instruction);
                return;
            case ins_agree_:
                requireKeys();
                agree(apdu, buffer);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void requireKeys() {
        if (!signing_pair_.getPrivate().isInitialized() || !signing_pair_.getPublic().isInitialized()
                || !agreement_pair_.getPrivate().isInitialized()
                || !agreement_pair_.getPublic().isInitialized()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    private void sendParameter(APDU apdu, byte[] buffer, byte instruction) {
        short length;
        if (instruction == ins_domain_) {
            ECKey domain = (ECKey) signing_pair_.getPublic();
            switch (buffer[ISO7816.OFFSET_P1]) {
                case 0:
                    length = domain.getField(buffer, (short) 0);
                    break;
                case 1:
                    length = domain.getA(buffer, (short) 0);
                    break;
                case 2:
                    length = domain.getB(buffer, (short) 0);
                    break;
                case 3:
                    length = domain.getG(buffer, (short) 0);
                    break;
                case 4:
                    length = domain.getR(buffer, (short) 0);
                    break;
                case 5:
                    length = Util.setShort(buffer, (short) 0, domain.getK());
                    break;
                default:
                    ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                    return;
            }
        } else {
            KeyPair pair = instruction == ins_signing_point_ ? signing_pair_ : agreement_pair_;
            length = ((ECPublicKey) pair.getPublic()).getW(buffer, (short) 0);
        }
        apdu.setOutgoingAndSend((short) 0, length);
    }

    private short receiveData(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        if (received != apdu.getIncomingLength()) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        return received;
    }

    private void processSignature(APDU apdu, byte[] buffer, byte instruction) {
        short length = receiveData(apdu);
        if (instruction == ins_verify_) {
            if (signature_length_[0] == 0) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            signer_.init(signing_pair_.getPublic(), Signature.MODE_VERIFY);
            if (!signer_.verify(buffer, data_offset_, length, signature_, (short) 0, signature_length_[0])) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            return;
        }
        signer_.init(signing_pair_.getPrivate(), Signature.MODE_SIGN);
        short written;
        if (instruction == ins_sign_digest_) {
            if (length != digest_length_) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            written = signer_.signPreComputedHash(buffer, data_offset_, length, signature_, (short) 0);
        } else {
            short first_length = (short) (length / 2);
            signer_.update(buffer, data_offset_, first_length);
            written = signer_.sign(buffer, (short) (data_offset_ + first_length),
                    (short) (length - first_length), signature_, (short) 0);
        }
        signature_length_[0] = (byte) written;
        Util.arrayCopyNonAtomic(signature_, (short) 0, buffer, (short) 0, written);
        apdu.setOutgoingAndSend((short) 0, written);
    }

    private void agree(APDU apdu, byte[] buffer) {
        short length = receiveData(apdu);
        if (length != point_length_) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        KeyAgreement agreement;
        switch (buffer[ISO7816.OFFSET_P1]) {
            case 0:
                agreement = plain_agreement_;
                break;
            case 1:
                agreement = hashed_agreement_;
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                return;
        }
        agreement.init(agreement_pair_.getPrivate());
        short size = agreement.generateSecret(buffer, data_offset_, length, secret_, (short) 0);
        short written = digest_.doFinal(secret_, (short) 0, size, buffer, (short) 0);
        Util.arrayFillNonAtomic(secret_, (short) 0, size, (byte) 0);
        apdu.setOutgoingAndSend((short) 0, written);
    }
}
