package transaction_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.Util;

/* Test commands for transactions, allocation and exceptional VM operations. */
public class TransactionTest extends Applet {
    private static final byte ins_exception_ = 0x01;
    private static final byte ins_atomic_copy_ = 0x02;
    private static final byte ins_get_value_ = 0x03;
    private static final byte ins_fill_array_ = 0x04;
    private static final byte ins_copy_array_ = 0x05;
    private static final byte ins_get_apdu_byte_ = 0x06;
    private static final byte ins_set_integer_ = 0x07;
    private static final byte ins_new_array_ = 0x08;
    private static final byte ins_native_method_ = 0x09;
    private static final byte ins_cyclic_test_ = 0x0A;
    private static final byte ins_request_deletion_ = 0x0B;
    private static final byte ins_put_static_ = 0x0C;

    short value_;
    byte[] data_ = new byte[4096];
    byte[] reserve_ = new byte[256];
    static short static_value_;
    static byte[] static_data_;
    static OwnerPIN pin_;

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new TransactionTest();
    }

    protected TransactionTest() {
        register();
    }

    public void process(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        if (selectingApplet()) {
            ISOException.throwIt(ISO7816.SW_NO_ERROR);
            return;
        }
        byte command_class = buffer[ISO7816.OFFSET_CLA];
        if (command_class != 0x00) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        switch (buffer[ISO7816.OFFSET_INS]) {
            case ins_exception_:
                value_ = (short) (1 / command_class);
                break;
            case ins_atomic_copy_:
                JCSystem.beginTransaction();
                Util.setShort(buffer, (short) 0, value_);
                JCSystem.commitTransaction();
                break;
            case ins_get_value_:
                sendShort(apdu, value_);
                break;
            case ins_fill_array_:
                JCSystem.beginTransaction();
                Util.arrayFillNonAtomic(data_, (short) 0, (short) 4096, buffer[ISO7816.OFFSET_P1]);
                JCSystem.commitTransaction();
                break;
            case ins_copy_array_:
                for (short index = 0; index < 255; index++) {
                    reserve_[index] = (byte) index;
                }
                copyReserve();
                break;
            case ins_get_apdu_byte_:
                buffer[(short) 0xFF9C] = buffer[(short) 0xFF9D];
                break;
            case ins_set_integer_:
                int test_value = 0x12345678;
                if ((short) (test_value >>> 16) != (short) 0x1234) {
                    ISOException.throwIt(ISO7816.SW_UNKNOWN);
                }
                break;
            case ins_new_array_:
                byte[] test_array = new byte[1024];
                if (test_array.length != 1024) {
                    ISOException.throwIt(ISO7816.SW_UNKNOWN);
                }
                break;
            case ins_native_method_:
                testNativeMethod((byte) 0, (byte) 1, (byte) 2);
                break;
            case ins_cyclic_test_:
                for (short iteration = 0; iteration < 1000; iteration++) {
                    copyReserve();
                    if (iteration % 100 != 0) {
                        sendShort(apdu, iteration);
                    }
                }
                break;
            case ins_request_deletion_:
                JCSystem.requestObjectDeletion();
                break;
            case ins_put_static_:
                static_value_ = (short) 0x30000;
                break;
        }
        JCSystem.makeTransientByteArray((short) 10, JCSystem.CLEAR_ON_DESELECT);
        pin_ = new OwnerPIN((byte) 3, (byte) 5);
        static_data_ = new byte[5];
        static_data_[0] = 0x04;
    }

    private void sendShort(APDU apdu, short value) {
        byte[] buffer = apdu.getBuffer();
        apdu.setOutgoing();
        apdu.setOutgoingLength((short) 2);
        buffer[0] = (byte) value;
        buffer[1] = (byte) (value >> 8);
        apdu.sendBytes((short) 0, (short) 2);
    }

    private void copyReserve() {
        JCSystem.beginTransaction();
        Util.arrayCopy(reserve_, (short) 0, data_, (short) 0, (short) 256);
        JCSystem.commitTransaction();
    }

    /* Entry point for the ACC_NATIVE test with a three-byte signature. */
    public void testNativeMethod(byte first, byte second, byte third) {
        Util.arrayCopy(reserve_, (short) 0, data_, (short) 0, (short) 256);
    }
}
