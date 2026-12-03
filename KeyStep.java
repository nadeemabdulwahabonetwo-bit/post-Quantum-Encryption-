import java.math.BigInteger;

/** One tier of the progression ladder. */
public record KeyStep(int stepIndex, BigInteger sequenceValue, long bitWidth) {}

/** Self-contained tamper-evident packet produced by encryption. */
public record EncryptedPacket(
        int        stepIndex,
        BigInteger sequenceValue,
        long       syncBlockHeight,
        long       bitWidth,
        byte[]     iv,
        byte[]     ciphertextWithGcmTag,
        byte[]     hmacSignature
) {}