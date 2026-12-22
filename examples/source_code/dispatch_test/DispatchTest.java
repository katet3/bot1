package dispatch_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

public final class DispatchTest extends Applet {
    private static short counter_ = 100;
    private static final byte[] increments_ = {3};
    private final Operation addition_;
    private final Operation subtraction_;

    private DispatchTest() {
        addition_ = new Addition();
        subtraction_ = new Subtraction();
        register();
    }

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new DispatchTest();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        short value = buffer[ISO7816.OFFSET_P1];
        short result;
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x10:
                Operation operation = buffer[ISO7816.OFFSET_P2] == 0 ? addition_ : subtraction_;
                result = operation.apply(value);
                break;
            case 0x11:
                try {
                    result = divide(value);
                } catch (ArithmeticException error) {
                    result = counter_;
                }
                break;
            case 0x12:
                result = counter_;
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                return;
        }
        Util.setShort(buffer, (short) 0, result);
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    private static short divide(short divisor) {
        try {
            return (short) (12 / divisor);
        } finally {
            counter_ += increments_[0];
        }
    }
}

interface Operation {
    short apply(short value);
}

abstract class Arithmetic implements Operation {
    public short step() {
        return 5;
    }

    public abstract short apply(short value);
}

final class Addition extends Arithmetic {
    public short apply(short value) {
        return (short) (value + step());
    }
}

final class Subtraction extends Arithmetic {
    public short apply(short value) {
        return (short) (value - step());
    }
}
