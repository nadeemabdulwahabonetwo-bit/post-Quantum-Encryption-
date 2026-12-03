initializeLadder ──► List<KeyStep>
getStepConfiguration(ladder, n) ──► KeyStep

deriveSplitKeys(step, root, bh)
   └─ hkdfSha512(ikm, salt, info, 32)   [×2, different info]
        ├─ extract : SHA-512(salt ‖ ikm) → PRK
        └─ expand  : SHA-512(T ‖ info ‖ i) → out

buildAad(step, bh) ──► byte[]  (metadata binding)

encrypt(plaintext, step, root, bh)
   ├─ deriveSplitKeys
   ├─ buildAad
   ├─ AES-256-GCM(plaintext, iv, aad)  ──► ct‖tag
   └─ computeHmac(hmacKey, aad, iv, ct) ──► mac
   ⇒ EncryptedPacket

decrypt(packet, ladder, root)
   ├─ getStepConfiguration
   ├─ metadata checks (seq, bitWidth, bh)
   ├─ deriveSplitKeys
   ├─ buildAad
   ├─ computeHmac ── compare (constant-time)
   └─ AES-256-GCM-decrypt(ct‖tag, iv, aad) ──► plaintext

encryptStream(in, out, step, root, bh)
   ├─ deriveSplitKeys
   ├─ header: [aadLen][aad][iv]
   ├─ SHAKE-256(aesKey ‖ iv) → keystream
   ├─ ct[i] = pt[i] XOR ks[i]   (64 KiB chunks)
   └─ HMAC-SHA512(aad ‖ iv ‖ ct ‖ len) → trailer

decryptStream(in, out, root, bh)
   ├─ parse header → parseAad → KeyStep
   ├─ deriveSplitKeys
   ├─ pass 1: HMAC verify over ct (constant-time)
   └─ pass 2: XOR-decrypt with SHAKE-256 keystream