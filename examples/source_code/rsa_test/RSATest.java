package rsa_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.RSAPublicKey;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/* Учебная проверка RSA с ключами, созданными внутри апплета. */
public final class RSATest extends Applet {
    private static final byte ins_generate_ = 0x10;
    private static final byte ins_modulus_ = 0x11;
    private static final byte ins_exponent_ = 0x12;
    private static final byte ins_clear_ = 0x13;
    private static final byte ins_sign_ = 0x20;
    private static final byte ins_verify_ = 0x21;
    private static final byte ins_sign_digest_ = 0x22;
    private static final byte ins_round_trip_ = 0x30;
    private static final short data_offset_ = ISO7816.OFFSET_CDATA;
    private static final short block_length_ = KeyBuilder.LENGTH_RSA_2048 / 8;

    private final KeyPair pair_;
    private final Signature pkcs_signature_;
    private final Signature pss_signature_;
    private final Cipher cipher_;
    private final byte[] signature_;
    private final byte[] ciphertext_;
    private final byte[] signature_ready_;

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new RSATest();
    }

    private RSATest() {
        pair_ = new KeyPair(KeyPair.ALG_RSA_CRT, KeyBuilder.LENGTH_RSA_2048);
        pkcs_signature_ = Signature.getInstance(Signature.ALG_RSA_SHA_256_PKCS1, false);
        pss_signature_ = Signature.getInstance(Signature.ALG_RSA_SHA_256_PKCS1_PSS, false);
        cipher_ = Cipher.getInstance(Cipher.ALG_RSA_PKCS1_OAEP, false);
        signature_ = JCSystem.makeTransientByteArray(block_length_, JCSystem.CLEAR_ON_DESELECT);
        ciphertext_ = JCSystem.makeTransientByteArray(block_length_, JCSystem.CLEAR_ON_DESELECT);
        signature_ready_ = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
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
                pair_.genKeyPair();
                signature_ready_[0] = 0;
                break;
            case ins_clear_:
                pair_.getPrivate().clearKey();
                pair_.getPublic().clearKey();
                signature_ready_[0] = 0;
                break;
            case ins_modulus_:
            case ins_exponent_:
                requireKey();
                RSAPublicKey public_key = (RSAPublicKey) pair_.getPublic();
                short size = instruction == ins_modulus_
                    ? public_key.getModulus(buffer, (short) 0)
                    : public_key.getExponent(buffer, (short) 0);
                apdu.setOutgoingAndSend((short) 0, size);
                break;
            case ins_sign_:
            case ins_verify_:
            case ins_sign_digest_:
                requireKey();
                processSignature(apdu, buffer, instruction);
                break;
            case ins_round_trip_:
                requireKey();
                roundTrip(apdu, buffer);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void requireKey() {
        if (!pair_.getPublic().isInitialized() || !pair_.getPrivate().isInitialized()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
    }

    private short receiveData(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        if (received != apdu.getIncomingLength()) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        return received;
    }

    private void processSignature(APDU apdu, byte[] buffer, byte instruction) {
        byte mode = buffer[ISO7816.OFFSET_P1];
        Signature operation = pkcs_signature_;
        if (mode == 1) {
            operation = pss_signature_;
        } else if (mode != 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        short length = receiveData(apdu);
        if (instruction == ins_verify_) {
            if (signature_ready_[0] == 0) {
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
            }
            operation.init(pair_.getPublic(), Signature.MODE_VERIFY);
            if (!operation.verify(buffer, data_offset_, length, signature_, (short) 0, block_length_)) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            return;
        }
        operation.init(pair_.getPrivate(), Signature.MODE_SIGN);
        short written;
        if (instruction == ins_sign_digest_) {
            if (length != 32) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            written = operation.signPreComputedHash(buffer, data_offset_, length, signature_, (short) 0);
        } else {
            short first_length = (short) (length >> 1);
            operation.update(buffer, data_offset_, first_length);
            written = operation.sign(buffer, (short) (data_offset_ + first_length),
                (short) (length - first_length), signature_, (short) 0);
        }
        signature_ready_[0] = 1;
        Util.arrayCopyNonAtomic(signature_, (short) 0, buffer, (short) 0, written);
        apdu.setOutgoingAndSend((short) 0, written);
    }

    private void roundTrip(APDU apdu, byte[] buffer) {
        short length = receiveData(apdu);
        if (length > block_length_ - 42) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        cipher_.init(pair_.getPublic(), Cipher.MODE_ENCRYPT);
        short first_length = (short) (length >> 1);
        short written = cipher_.update(buffer, data_offset_, first_length, ciphertext_, (short) 0);
        written += cipher_.doFinal(buffer, (short) (data_offset_ + first_length),
            (short) (length - first_length), ciphertext_, written);
        cipher_.init(pair_.getPrivate(), Cipher.MODE_DECRYPT);
        short decoded = cipher_.doFinal(ciphertext_, (short) 0, written, buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, decoded);
    }
}
