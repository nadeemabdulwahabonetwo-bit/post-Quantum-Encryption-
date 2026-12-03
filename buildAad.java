/** Deterministic byte encoding of (stepIndex, bitWidth, blockHeight, sequenceValue). */
public static byte[] buildAad(KeyStep step, long blockHeight) {
    byte[] seq = step.sequenceValue().toByteArray();
    ByteBuffer buf = ByteBuffer.allocate(4 + 8 + 8 + seq.length);
    buf.putInt(step.stepIndex());
    buf.putLong(step.bitWidth());
    buf.putLong(blockHeight);
    buf.put(seq);
    return buf.array();
}