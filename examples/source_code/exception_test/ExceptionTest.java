package exception_test;

import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.Applet;
import javacard.framework.CardRuntimeException;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.TransactionException;

/* Проверка исключений апплета, виртуальной машины и Java Card API. */
public final class ExceptionTest extends Applet {
    private static final byte ins_divide_ = 0x10;
    private static final byte ins_translate_status_ = 0x11;
    private static final byte ins_rethrow_status_ = 0x12;
    private static final byte ins_transaction_ = 0x13;
    private static final byte ins_custom_exception_ = 0x14;
    private static final byte ins_throw_null_ = 0x15;

    private ExceptionTest() {
        register();
    }

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new ExceptionTest();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case ins_divide_:
                try {
                    buffer[0] = divide(buffer[ISO7816.OFFSET_P1]);
                } catch (ArithmeticException error) {
                    ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                }
                apdu.setOutgoingAndSend((short) 0, (short) 1);
                return;
            case ins_translate_status_:
                try {
                    throwStatus();
                } catch (APDUException error) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                } catch (CardRuntimeException error) {
                    ISOException.throwIt((short) (error.getReason() + 1));
                }
                return;
            case ins_rethrow_status_:
                try {
                    throwStatus();
                } catch (CardRuntimeException error) {
                    throw error;
                }
                return;
            case ins_transaction_:
                JCSystem.beginTransaction();
                try {
                    JCSystem.beginTransaction();
                } catch (TransactionException error) {
                    JCSystem.abortTransaction();
                    buffer[0] = (byte) error.getReason();
                    apdu.setOutgoingAndSend((short) 0, (short) 1);
                }
                return;
            case ins_custom_exception_:
                try {
                    throw new AppletException();
                } catch (RuntimeException error) {
                    return;
                }
            case ins_throw_null_:
                try {
                    throw null;
                } catch (NullPointerException error) {
                    return;
                }
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private static byte divide(byte divisor) {
        return (byte) (5 / divisor);
    }

    private static void throwStatus() {
        ISOException.throwIt(ISO7816.SW_WRONG_DATA);
    }
}

@SuppressWarnings("serial")
final class AppletException extends RuntimeException {
}
