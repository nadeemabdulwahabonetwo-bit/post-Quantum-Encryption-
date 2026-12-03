public static byte[] decrypt(EncryptedPacket packet, List<KeyStep> ladder,
                             byte[] rootSecret) throws Exception {
    KeyStep step = getStepConfiguration(ladder, packet.stepIndex());

    // 1. Reject metadata drift
    if (!step.sequenceValue().equals(packet.sequenceValue()))
        throw new SecurityException("TAMPER: sequence mismatch");
    if (step.bitWidth() != packet.bitWidth())
        throw new SecurityException("TAMPER: bitWidth mismatch");
    if (packet.syncBlockHeight() < 0)
        throw new SecurityException("TAMPER: negative block height");

    byte[][] keys = deriveSplitKeys(step, rootSecret, packet.syncBlockHeight());
    byte[] aesKey  = keys[0];
    byte[] hmacKey = keys[1];

    byte[] aad = buildAad(step, packet.syncBlockHeight());

    // 2. Constant-time HMAC check BEFORE decryption
    byte[] expected = computeHmac(hmacKey, aad, packet.iv(),
                                  packet.ciphertextWithGcmTag());
    if (!MessageDigest.isEqual(expected, packet.hmacSignature()))
        throw new SecurityException("TAMPER: HMAC-SHA512 failed");

    // 3. AES-GCM decrypt (tag verified inside doFinal)
    try {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE,
                    new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(128, packet.iv()));
        cipher.updateAAD(aad);
        return cipher.doFinal(packet.ciphertextWithGcmTag());
    } finally {
        Arrays.fill(aesKey,  (byte) 0);
        Arrays.fill(hmacKey, (byte) 0);
    }
}