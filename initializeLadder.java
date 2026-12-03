private static final long MAX_TIER_BITS = 1L << 40; // 1 Tb cap

/** Build the fixed seed rows (steps 1..11) of the ladder. */
private static void initializeLadder(List<KeyStep> ladder) {
    long[] seed = {1, 2, 3, 5, 7, 11, 14, 22, 38};
    for (int i = 0; i < seed.length; i++) {
        ladder.add(new KeyStep(i + 1, BigInteger.valueOf(seed[i]), 1L << i));
    }
    BigInteger prev = BigInteger.valueOf(38);
    for (int step = 10; step <= 11; step++) {
        prev = prev.add(BigInteger.TWO.pow(step - 5));   // +32, +64
        ladder.add(new KeyStep(step, prev, 1L << (step - 1)));
    }
}

/** Return the KeyStep for any step number (extends the ladder on demand). */
public static KeyStep getStepConfiguration(List<KeyStep> ladder, int stepNumber) {
    if (stepNumber < 1) throw new IllegalArgumentException("stepNumber >= 1");
    if (stepNumber <= ladder.size()) return ladder.get(stepNumber - 1);

    KeyStep last = ladder.get(ladder.size() - 1);
    BigInteger seq  = last.sequenceValue();
    long       bits = last.bitWidth();
    for (int s = ladder.size() + 1; s <= stepNumber; s++) {
        seq  = seq.add(BigInteger.TWO.pow(Math.min(s - 3, 62)));
        bits = Math.min(bits + 1024L, MAX_TIER_BITS);
    }
    return new KeyStep(stepNumber, seq, bits);
}