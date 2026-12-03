/**
 * RFC 5869 HKDF-SHA512.
 * @param ikm     input keying material (ML-KEM root secret)
 * @param salt    non-secret salt (binds ladder metadata)
 * @param info    domain-separation label
 * @param length  output length in bytes
 */
public static byte[] hkdfSha512(byte[] ikm, byte[] salt,
                                byte[] info, int length) throws Exception {
    MessageDigest sha = MessageDigest.getInstance("SHA-512");

    // --- Extract ---
    if (salt == null || salt.length == 0) salt = new byte[64];
    sha.update(salt);
    sha.update(ikm);
    byte[] prk = sha.digest();                    // 64-byte PRK

    // --- Expand ---
    byte[] out = new byte[length];
    byte[] t   = new byte[0];
    int    off = 0;
    for (int i = 1; off < length; i++) {
        sha.reset();
        sha.update(t);
        sha.update(info);
        sha.update((byte) i);
        t = sha.digest();
        int n = Math.min(t.length, length - off);
        System.arraycopy(t, 0, out, off, n);
        off += n;
    }
    Arrays.fill(prk, (byte) 0);
    Arrays.fill(t,   (byte) 0);
    return out;
}

/** Derive independent AES-256 and HMAC-SHA512 keys for one (step, blockHeight). */
public static byte[][] deriveSplitKeys(KeyStep step, byte[] rootSecret,
                                       long blockHeight) throws Exception {
    ByteBuffer saltBuf = ByteBuffer.allocate(4 + 8 + 8);
    saltBuf.putInt(step.stepIndex());
    saltBuf.putLong(step.bitWidth());
    saltBuf.putLong(blockHeight);

    byte[] aesKey  = hkdfSha512(rootSecret, saltBuf.array(),
            "TPQC/v3|aes-256-gcm".getBytes(StandardCharsets.US_ASCII), 32);
    byte[] hmacKey = hkdfSha512(rootSecret, saltBuf.array(),
            "TPQC/v3|hmac-sha512".getBytes(StandardCharsets.US_ASCII), 32);
    return new byte[][] { aesKey, hmacKey };
}