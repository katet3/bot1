package extensions_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacardx.framework.math.BigNumber;
import javacardx.framework.string.StringException;
import javacardx.framework.string.StringUtil;
import javacardx.framework.tlv.BERTLV;
import javacardx.framework.tlv.TLVException;
import javacardx.framework.util.ArrayLogic;
import javacardx.framework.util.UtilException;
import javacardx.framework.util.intx.JCint;

public final class ExtensionsTest extends Applet {
    private final short[] words_;
    private final BigNumber total_;

    private ExtensionsTest() {
        words_ = new short[8];
        total_ = new BigNumber((short) 2);
        register();
    }

    public static void install(byte[] data, short offset, byte length) {
        new ExtensionsTest();
    }

    private void repack(APDU apdu, byte[] buffer, short count) {
        try {
            short size = ArrayLogic.arrayCopyRepack(buffer, (short) 5, count, words_, (short) 0);
            short end = ArrayLogic.arrayCopyRepackNonAtomic(words_, (short) 0, size, buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, end);
        } catch (UtilException error) {
            ISOException.throwIt((short) (0x6A00 | error.getReason()));
        }
    }

    private void accumulate(APDU apdu, byte[] buffer, short count) {
        try {
            total_.add(buffer, (short) 5, count, BigNumber.FORMAT_BCD);
            total_.toBytes(buffer, (short) 0, (short) 2, BigNumber.FORMAT_HEX);
            apdu.setOutgoingAndSend((short) 0, (short) 2);
        } catch (ArithmeticException error) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
    }

    private static void structure(APDU apdu, byte[] buffer, short count) {
        try {
            BERTLV item = BERTLV.getInstance(buffer, (short) 5, count);
            short size = item.toBytes(buffer, (short) 0);
            apdu.setOutgoingAndSend((short) 0, size);
        } catch (TLVException error) {
            ISOException.throwIt((short) (0x6B00 | error.getReason()));
        }
    }

    private static void number(APDU apdu, byte[] buffer, short count) {
        try {
            short value = StringUtil.parseShortInteger(buffer, (short) 5, count);
            Util.setShort(buffer, (short) 0, value);
            apdu.setOutgoingAndSend((short) 0, (short) 2);
        } catch (StringException error) {
            ISOException.throwIt((short) (0x6C00 | error.getReason()));
        }
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        short count = apdu.setIncomingAndReceive();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x10:
                repack(apdu, buffer, count);
                return;
            case 0x11:
                accumulate(apdu, buffer, count);
                return;
            case 0x12:
                structure(apdu, buffer, count);
                return;
            case 0x13:
                number(apdu, buffer, count);
                return;
            case 0x14:
                JCint.setInt(buffer, (short) 0, JCint.getInt(buffer, (short) 5) + 1);
                apdu.setOutgoingAndSend((short) 0, (short) 4);
                return;
            case 0x15:
                Util.setShort(buffer, (short) 0, StringUtil.codePointCount(buffer, (short) 5, count));
                apdu.setOutgoingAndSend((short) 0, (short) 2);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
