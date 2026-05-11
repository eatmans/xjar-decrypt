package com.z0fsec;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Enumeration;
import java.util.function.Consumer;
import java.util.jar.*;

/**
 * 自定义ECB模式解密引擎
 *
 * 加密参数 (已验证):
 *   算法: AES/ECB/PKCS5Padding
 *   密钥: SHA-512(password)[:16] 直接截取
 *   IV:   无 (ECB 模式)
 */
public class CustomEcbDecryptor {

    public static void decrypt(File srcJar, File destJar, String password, Consumer<String> logger) throws Exception {
        if (logger == null) logger = s -> {};

        logger.accept("[*] 自定义ECB模式解密启动");

        // 派生密钥: SHA-512(password)[:16]
        MessageDigest md = MessageDigest.getInstance("SHA-512");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        byte[] aesKey = new byte[16];
        System.arraycopy(digest, 0, aesKey, 0, 16);

        logger.accept("[*] 密钥 (hex): " + hex(aesKey));
        logger.accept("[*] 算法: AES/ECB/PKCS5Padding");
        logger.accept("[*] 输入:  " + srcJar.getAbsolutePath());
        logger.accept("[*] 输出:  " + destJar.getAbsolutePath());

        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        SecretKeySpec keySpec = new SecretKeySpec(aesKey, "AES");

        int totalEntries = 0;
        int decryptedEntries = 0;
        int copiedEntries = 0;

        try (JarFile jarIn = new JarFile(srcJar);
             JarOutputStream jarOut = new JarOutputStream(
                 new BufferedOutputStream(new FileOutputStream(destJar)))) {

            Enumeration<JarEntry> entries = jarIn.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();
                totalEntries++;

                // --- 处理 MANIFEST.MF ---
                if ("META-INF/MANIFEST.MF".equals(name)) {
                    Manifest manifest;
                    try (InputStream is = jarIn.getInputStream(entry)) {
                        manifest = new Manifest(is);
                    }

                    Attributes mainAttrs = manifest.getMainAttributes();
                    String bootMain = mainAttrs.getValue("Boot-Main-Class");
                    if (bootMain != null) {
                        mainAttrs.putValue("Main-Class", bootMain);
                        mainAttrs.remove(new Attributes.Name("Boot-Main-Class"));
                        logger.accept("[*] MANIFEST 修复: Main-Class -> " + bootMain);
                    }
                    // 清理 XJar 头
                    String[] xjarHeaders = {"XJar-Algorithm", "XJar-Keysize", "XJar-Ivsize", "XJar-Password"};
                    for (String h : xjarHeaders) {
                        if (mainAttrs.getValue(h) != null) {
                            mainAttrs.remove(new Attributes.Name(h));
                            logger.accept("[*] MANIFEST 移除: " + h);
                        }
                    }

                    JarEntry manifestEntry = new JarEntry(name);
                    manifestEntry.setTime(entry.getTime());
                    jarOut.putNextEntry(manifestEntry);
                    manifest.write(jarOut);
                    jarOut.closeEntry();
                    copiedEntries++;
                    continue;
                }

                // --- 跳过目录 ---
                if (entry.isDirectory()) {
                    JarEntry outEntry = new JarEntry(name);
                    outEntry.setTime(entry.getTime());
                    jarOut.putNextEntry(outEntry);
                    jarOut.closeEntry();
                    copiedEntries++;
                    continue;
                }

                // --- 其他条目 ---
                JarEntry outEntry = new JarEntry(name);
                outEntry.setTime(entry.getTime());
                outEntry.setCompressedSize(-1);
                jarOut.putNextEntry(outEntry);

                try (InputStream is = jarIn.getInputStream(entry)) {
                    byte[] data = is.readAllBytes();

                    boolean shouldDecrypt = false;
                    if (name.startsWith("BOOT-INF/classes/") && name.endsWith(".class")) {
                        if (data.length >= 4 && !(data[0] == (byte) 0xCA && data[1] == (byte) 0xFE
                                && data[2] == (byte) 0xBA && data[3] == (byte) 0xBE)) {
                            shouldDecrypt = true;
                        }
                    }

                    if (shouldDecrypt) {
                        try {
                            cipher.init(Cipher.DECRYPT_MODE, keySpec);
                            byte[] decrypted = cipher.doFinal(data);

                            if (decrypted.length >= 4 && decrypted[0] == (byte) 0xCA && decrypted[1] == (byte) 0xFE
                                    && decrypted[2] == (byte) 0xBA && decrypted[3] == (byte) 0xBE) {
                                jarOut.write(decrypted);
                                decryptedEntries++;
                                logger.accept("[+] 解密: " + name + " (" + data.length + " -> " + decrypted.length + ")");
                            } else {
                                logger.accept("[!] 解密失败 (非有效class): " + name);
                                jarOut.write(data);
                                copiedEntries++;
                            }
                        } catch (Exception e) {
                            logger.accept("[!] 解密异常: " + name + " - " + e.getMessage());
                            jarOut.write(data);
                            copiedEntries++;
                        }
                    } else {
                        jarOut.write(data);
                        copiedEntries++;
                    }
                }
                jarOut.closeEntry();
            }
        }

        logger.accept("");
        logger.accept("[*] 解密完成!");
        logger.accept("[*] 总条目数: " + totalEntries);
        logger.accept("[*] 成功解密: " + decryptedEntries);
        logger.accept("[*] 直接复制: " + copiedEntries);
        logger.accept("[*] 输出文件: " + destJar.getAbsolutePath());
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte val : b) sb.append(String.format("%02x ", val));
        return sb.toString().trim();
    }
}
