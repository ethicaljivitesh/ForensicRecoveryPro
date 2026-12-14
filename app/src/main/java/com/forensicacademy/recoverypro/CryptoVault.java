package com.forensicacademy.recoverypro;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.nio.ByteBuffer;
import java.security.KeyStore;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** AES-256-GCM with a hardware-backed, non-exportable Android Keystore key. */
public final class CryptoVault {
    private CryptoVault() {}

    private static final byte[] MAGIC = {'F', 'A', 'E', '1'};

    private static SecretKey key() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (!ks.containsAlias(Const.KEY_ALIAS)) {
            KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
            kg.init(new KeyGenParameterSpec.Builder(Const.KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build());
            kg.generateKey();
        }
        return (SecretKey) ks.getKey(Const.KEY_ALIAS, null);
    }

    public static byte[] encrypt(byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key());
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain);
        ByteBuffer bb = ByteBuffer.allocate(MAGIC.length + 1 + iv.length + ct.length);
        bb.put(MAGIC).put((byte) iv.length).put(iv).put(ct);
        return bb.array();
    }

    public static byte[] decrypt(byte[] blob) throws Exception {
        if (blob.length < 6) throw new IllegalArgumentException("Not a .fae file");
        for (int i = 0; i < MAGIC.length; i++) if (blob[i] != MAGIC[i]) throw new IllegalArgumentException("Not a .fae file");
        int ivLen = blob[4] & 0xFF;
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, blob, 5, ivLen));
        return c.doFinal(blob, 5 + ivLen, blob.length - 5 - ivLen);
    }
}
