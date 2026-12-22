package signature_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.Checksum;
import javacard.security.HMACKey;
import javacard.security.InitializedMessageDigest;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.Signature;

/* Учебный апплет для проверки MAC, контрольных сумм и продолжения SHA-256. */
public final class SignatureTest extends Applet {
    private static final byte ins_set_key_ = 0x10;
    private static final byte ins_clear_key_ = 0x11;
    private static final byte ins_sign_ = 0x20;
    private static final byte ins_verify_ = 0x21;
    private static final byte ins_crc16_ = 0x30;
    private static final byte ins_crc32_ = 0x31;
    private static final byte ins_check_crc16_ = 0x32;
    private static final byte ins_resume_digest_ = 0x40;
    private static final byte ins_digest_ = 0x41;
    private static final short key_length_ = 20;
    private static final short digest_length_ = 32;
    private static final short count_length_ = 8;
    private static final short data_offset_ = ISO7816.OFFSET_CDATA;

    private final HMACKey key_;
    private final Signature signature_;
    private final Checksum crc16_;
    private final Checksum crc32_;
    private final InitializedMessageDigest digest_;

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new SignatureTest();
    }

    private SignatureTest() {
        key_ = (HMACKey) KeyBuilder.buildKey(KeyBuilder.TYPE_HMAC_TRANSIENT_DESELECT,
            (short) (key_length_ * 8), false);
        signature_ = Signature.getInstance(Signature.ALG_HMAC_SHA_256, false);
        crc16_ = Checksum.getInstance(Checksum.ALG_ISO3309_CRC16, false);
        crc32_ = Checksum.getInstance(Checksum.ALG_ISO3309_CRC32, false);
        digest_ = MessageDigest.getInitializedMessageDigestInstance(MessageDigest.ALG_SHA_256, false);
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
        if (instruction == ins_clear_key_) {
            key_.clearKey();
            return;
        }
        short length = apdu.setIncomingAndReceive();
        if (length != apdu.getIncomingLength()) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        switch (instruction) {
            case ins_set_key_:
                if (length != key_length_) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                key_.setKey(buffer, data_offset_, length);
                break;
            case ins_sign_:
            case ins_verify_:
                processSignature(apdu, buffer, length, instruction);
                break;
            case ins_crc16_:
            case ins_crc32_:
                processChecksum(apdu, buffer, length, instruction);
                break;
            case ins_check_crc16_:
                crc16_.doFinal(buffer, data_offset_, length, buffer, (short) 0);
                if (Util.getShort(buffer, (short) 0) != (short) 0xCE3C) {
                    ISOException.throwIt(ISO7816.SW_DATA_INVALID);
                }
                break;
            case ins_resume_digest_:
            case ins_digest_:
                processDigest(apdu, buffer, length, instruction);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void processSignature(APDU apdu, byte[] buffer, short length, byte instruction) {
        if (!key_.isInitialized()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (instruction == ins_verify_) {
            signature_.init(key_, Signature.MODE_VERIFY);
            short tag_length = signature_.getLength();
            if (length < tag_length) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            short message_length = (short) (length - tag_length);
            if (!signature_.verify(buffer, data_offset_, message_length, buffer,
                    (short) (data_offset_ + message_length), tag_length)) {
                ISOException.throwIt(ISO7816.SW_DATA_INVALID);
            }
            return;
        }
        signature_.init(key_, Signature.MODE_SIGN);
        short first_length = (short) (length >> 1);
        signature_.update(buffer, data_offset_, first_length);
        short written = signature_.sign(buffer, (short) (data_offset_ + first_length),
            (short) (length - first_length), buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, written);
    }

    private void processChecksum(APDU apdu, byte[] buffer, short length, byte instruction) {
        Checksum checksum = crc16_;
        short initial_length = 2;
        if (instruction == ins_crc32_) {
            checksum = crc32_;
            initial_length = 4;
        }
        if (length < initial_length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        checksum.init(buffer, data_offset_, initial_length);
        short start = (short) (data_offset_ + initial_length);
        short remaining = (short) (length - initial_length);
        short first_length = (short) (remaining >> 1);
        checksum.update(buffer, start, first_length);
        short written = checksum.doFinal(buffer, (short) (start + first_length),
            (short) (remaining - first_length), buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, written);
    }

    private void processDigest(APDU apdu, byte[] buffer, short length, byte instruction) {
        short start = data_offset_;
        if (instruction == ins_resume_digest_) {
            if (length < digest_length_ + count_length_) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            digest_.setInitialDigest(buffer, start, digest_length_, buffer,
                (short) (start + digest_length_), count_length_);
            start += digest_length_ + count_length_;
            length -= digest_length_ + count_length_;
        } else {
            digest_.reset();
        }
        short first_length = (short) (length >> 1);
        digest_.update(buffer, start, first_length);
        short written = digest_.doFinal(buffer, (short) (start + first_length),
            (short) (length - first_length), buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, written);
    }
}
