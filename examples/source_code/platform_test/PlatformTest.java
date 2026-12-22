package platform_test;

import javacard.framework.APDU;
import javacard.framework.APDUException;
import javacard.framework.Applet;
import javacard.framework.AppletEvent;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.TransactionException;
import javacard.framework.Util;
import javacardx.apdu.ExtendedLength;

public final class PlatformTest extends Applet implements AppletEvent, ExtendedLength {
    private static Object retained_;
    private static short attempts_;
    private final short[] memory_;
    private final byte[] storage_;

    private PlatformTest() {
        memory_ = new short[2];
        storage_ = new byte[8];
        register();
    }

    public static void install(byte[] data, short offset, byte length) {
        new PlatformTest();
    }

    public void uninstall() {
        attempts_++;
        if (retained_ == null) {
            ISOException.throwIt(ISO7816.SW_UNKNOWN);
        }
    }

    private static void sendShort(APDU apdu, short value) {
        Util.setShort(apdu.getBuffer(), (short) 0, value);
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    private static void transport(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        buffer[0] = APDU.getProtocol();
        buffer[1] = apdu.getNAD();
        Util.setShort(buffer, (short) 2, APDU.getInBlockSize());
        Util.setShort(buffer, (short) 4, APDU.getOutBlockSize());
        Util.setShort(buffer, (short) 6, JCSystem.getVersion());
        APDU.waitExtension();
        apdu.setOutgoingNoChaining();
        apdu.setOutgoingLength((short) 8);
        apdu.sendBytes((short) 0, (short) 8);
    }

    private void resources(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        JCSystem.getAvailableMemory(memory_, (short) 0, JCSystem.MEMORY_TYPE_PERSISTENT);
        Util.setShort(buffer, (short) 0, memory_[0]);
        Util.setShort(buffer, (short) 2, memory_[1]);
        Util.setShort(buffer, (short) 4, JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT));
        Util.setShort(buffer, (short) 6, JCSystem.getMaxCommitCapacity());
        JCSystem.beginTransaction();
        Util.setShort(storage_, (short) 0, (short) 123);
        Util.setShort(buffer, (short) 8, JCSystem.getUnusedCommitCapacity());
        JCSystem.abortTransaction();
        Util.setShort(buffer, (short) 10, Util.getShort(storage_, (short) 0));
        apdu.setOutgoingAndSend((short) 0, (short) 12);
    }

    private void commitCapacity(APDU apdu, byte parameter) {
        JCSystem.beginTransaction();
        try {
            storage_[(short) (parameter & 7)] = 1;
            storage_[0] = 2;
            short remaining = JCSystem.getUnusedCommitCapacity();
            JCSystem.abortTransaction();
            sendShort(apdu, remaining);
        } catch (TransactionException error) {
            JCSystem.abortTransaction();
            ISOException.throwIt((short) (0x6F00 | error.getReason()));
        }
    }

    private void references(APDU apdu, byte parameter) {
        Object other = parameter == 0 ? this : null;
        Object current = this;
        if (current.equals(other)) {
            sendShort(apdu, (short) 1);
            return;
        }
        try {
            other.equals(current);
        } catch (RuntimeException error) {
            if (error instanceof NullPointerException && error.equals(error)) {
                sendShort(apdu, (short) 2);
                return;
            }
        }
        ISOException.throwIt(ISO7816.SW_UNKNOWN);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        byte parameter = buffer[ISO7816.OFFSET_P1];
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x10:
                transport(apdu);
                return;
            case 0x11:
                resources(apdu);
                return;
            case 0x12:
                references(apdu, parameter);
                return;
            case 0x13:
                try {
                    register();
                } catch (SystemException error) {
                    sendShort(apdu, error.getReason());
                }
                return;
            case 0x14:
                try {
                    apdu.setOutgoingNoChaining();
                    APDU.waitExtension();
                } catch (APDUException error) {
                    ISOException.throwIt((short) (0x6F00 | error.getReason()));
                }
                return;
            case 0x15:
                Object global = JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_BYTE, (short) 8);
                try {
                    retained_ = global;
                } catch (SecurityException error) {
                    sendShort(apdu, JCSystem.isTransient(global));
                }
                return;
            case 0x16:
                retained_ = parameter == 0 ? null : this;
                sendShort(apdu, attempts_);
                return;
            case 0x17:
                commitCapacity(apdu, parameter);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }
}
