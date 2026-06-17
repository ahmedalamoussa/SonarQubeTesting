package demo.security.util;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;

public class AsymmetricEncryptionUtil {
    private KeyPair keyPair;

    public void generateKeys(int keySize) throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        SecureRandom random = SecureRandom.getInstanceStrong();
// Utilisez le schéma PKCS1v1.5 pour le padding
Cipher cipher = Cipher.getInstance("RSA/PKCS1Padding");
        PrivateKey privateKey = keyPair.getPrivate();
        Cipher cipher = Cipher.getInstance("RSA");
        cipher.init(Cipher.DECRYPT_MODE, privateKey);
        byte[] decodedBytes = Base64.getDecoder().decode(ciphertext);
        byte[] decryptedBytes = cipher.doFinal(decodedBytes);
        return new String(decryptedBytes, "UTF-8");
    }

    public static void main(String[] args) {
        try {
// Utilisez OAEP (Optimal Asymmetric Encryption Padding) pour la méthode d'encryptage
AsymmetricEncryptionUtil util = new AsymmetricEncryptionUtil();
util.generateKeys(2048, "OAEPWithSHA-256AndMGF1Padding");
String encrypted = util.encrypt("Hello, World!", "OAEPWithSHA-256AndMGF1Padding");
System.out.println("Encrypted: " + encrypted);
String decrypted = util.decrypt(encrypted, "OAEPWithSHA-256AndMGF1Padding");
System.out.println("Decrypted: " + decrypted);
