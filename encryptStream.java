/** Encrypt a stream: SHAKE-256 keystream XOR, HMAC-SHA512 trailer. */
public static void encryptStream(InputStream in, OutputStream out,
                                 KeyStep step, byte[] rootSecret,
                                 long blockHeight) throws Exception {
    byte[][] keys = deriveSplitKeys(step, rootSecret, blockHeight);
    byte[] aesKey = keys[0], hmacKey = keys[1];

    byte[] iv  = new byte[12];
    new SecureRandom().nextBytes(iv);
    byte[] aad = buildAad(step, blockHeight);

    // header: [4B aadLen][aad][12B iv]
    out.write(ByteBuffer.allocate(4).putInt(aad.length).array());
    out.write(aad);
    out.write(iv);

    SHAKEDigest xof = new SHAKEDigest(256);
    xof.update(aesKey, 0, aesKey.length);
    xof.update(iv,    0, iv.length);

    Mac mac = Mac.getInstance("HmacSHA512");
    mac.init(new SecretKeySpec(hmacKey, "HmacSHA512"));
    mac.update(aad);
    mac.update(iv);

    byte[] kbuf = new byte[64 * 1024];
    byte[] pbuf = new byte[64 * 1024];
    byte[] cbuf = new byte[64 * 1024];
    long total = 0;
    int n;
    while ((n = in.read(pbuf)) > 0) {
        xof.output(kbuf, 0, n);
        for (int i = 0; i < n; i++) cbuf[i] = (byte) (pbuf[i] ^ kbuf[i]);
        out.write(cbuf, 0, n);
        mac.update(cbuf, 0, n);
        total += n;
    }
    mac.update(ByteBuffer.allocate(8).putLong(total).array());
    out.write(mac.doFinal());

    Arrays.fill(aesKey,  (byte) 0);
    Arrays.fill(hmacKey, (byte) 0);
}

/** Decrypt a stream: verify HMAC first, then XOR-decrypt. */
public static void decryptStream(InputStream in, OutputStream out,
                                 byte[] rootSecret, long blockHeight) throws Exception {
    // --- parse header ---
    int aadLen = ByteBuffer.wrap(in.readNBytes(4)).getInt();
    byte[] aad = in.readNBytes(aadLen);
    byte[] iv  = in.readNBytes(12);

    KeyStep step  = parseAad(aad, blockHeight);
    byte[][] keys = deriveSplitKeys(step, rootSecret, blockHeight);
    byte[] aesKey = keys[0], hmacKey = keys[1];

    // --- pass 1: verify HMAC (buffer ciphertext to temp file) ---
    File tmp = File.createTempFile("tpqc-", ".bin");
    tmp.deleteOnExit();
    long total = 0;
    try (OutputStream t = new BufferedOutputStream(new FileOutputStream(tmp))) {
        byte[] buf = new byte[64 * 1024];
        int n;
        while ((n = in.read(buf)) > 0) { t.write(buf, 0, n); total += n; }
    }
    long ctLen = total - 64;

    Mac mac = Mac.getInstance("HmacSHA512");
    mac.init(new SecretKeySpec(hmacKey, "HmacSHA512"));
    mac.update(aad);
    mac.update(iv);
    try (InputStream c = new BufferedInputStream(new FileInputStream(tmp))) {
        byte[] buf = new byte[64 * 1024];
        long left = ctLen;
        while (left > 0) {
            int want = (int) Math.min(buf.length, left);
            int got  = c.read(buf, 0, want);
            if (got < 0) break;
            mac.update(buf, 0, got);
            left -= got;
        }
    }
    mac.update(ByteBuffer.allocate(8).putLong(ctLen).array());
    byte[] expected = mac.doFinal();

    byte[] actual = new byte[64];
    try (InputStream c = new FileInputStream(tmp)) {
        c.skipNBytes(ctLen);
        c.readNBytes(actual, 0, 64);
    }
    if (!MessageDigest.isEqual(expected, actual))
        throw new SecurityException("TAMPER: streaming HMAC failed");

    // --- pass 2: decrypt ---
    SHAKEDigest xof = new SHAKEDigest(256);
    xof.update(aesKey, 0, aesKey.length);
    xof.update(iv,    0, iv.length);

    try (InputStream c = new BufferedInputStream(new FileInputStream(tmp))) {
        byte[] kbuf = new byte[64 * 1024];
        byte[] cbuf = new byte[64 * 1024];
        byte[] pbuf = new byte[64 * 1024];
        long left = ctLen;
        while (left > 0) {
            int want = (int) Math.min(cbuf.length, left);
            int got  = c.read(cbuf, 0, want);
            if (got < 0) break;
            xof.output(kbuf, 0, got);
            for (int i = 0; i < got; i++) pbuf[i] = (byte) (cbuf[i] ^ kbuf[i]);
            out.write(pbuf, 0, got);
            left -= got;
        }
    } finally {
        tmp.delete();
        Arrays.fill(aesKey,  (byte) 0);
        Arrays.fill(hmacKey, (byte) 0);
    }
}

/** Reconstruct KeyStep from AAD bytes (mirror of buildAad). */
private static KeyStep parseAad(byte[] aad, long expectedBlockHeight) {
    ByteBuffer buf = ByteBuffer.wrap(aad);
    int stepIndex = buf.getInt();
    long bitWidth = buf.getLong();
    long bh       = buf.getLong();
    if (bh != expectedBlockHeight)
        throw new SecurityException("TAMPER: block height mismatch");
    byte[] seq = new byte[buf.remaining()];
    buf.get(seq);
    return new KeyStep(stepIndex, new BigInteger(seq), bitWidth);
}