public static EncryptedPacket encrypt(byte[] plaintext, KeyStep step,
                                      byte[] rootSecret, long blockHeight) throws Exception {
    byte[][] keys = deriveSplitKeys(step, rootSecret, blockHeight);
    byte[] aesKey  = keys[0];
    byte[] hmacKey = keys[1];

    byte[] iv = new byte[12];
    new SecureRandom().nextBytes(iv);

    byte[] aad = buildAad(step, blockHeight);

    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
    cipher.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(aesKey, "AES"),
                new GCMParameterSpec(128, iv));
    cipher.updateAAD(aad);
    byte[] ct = cipher.doFinal(plaintext);

    byte[] mac = computeHmac(hmacKey, aad, iv, ct);

    Arrays.fill(aesKey,  (byte) 0);
    Arrays.fill(hmacKey, (byte) 0);

    return new EncryptedPacket(step.stepIndex(), step.sequenceValue(),
                               blockHeight, step.bitWidth(), iv, ct, mac);
}