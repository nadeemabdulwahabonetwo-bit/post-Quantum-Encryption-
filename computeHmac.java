public static byte[] computeHmac(byte[] hmacKey, byte[] aad,
                                 byte[] iv, byte[] ciphertext) throws Exception {
    Mac mac = Mac.getInstance("HmacSHA512");
    mac.init(new SecretKeySpec(hmacKey, "HmacSHA512"));
    mac.update(aad);
    mac.update(iv);
    mac.update(ciphertext);
    return mac.doFinal();
}