package com.z0fsec;

import java.io.File;
import java.io.IOException;
import java.util.Enumeration;
import java.util.jar.Attributes;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.jar.Manifest;

/**
 * 自动检测加密类型
 *
 * 检测逻辑:
 * 1. 检查 JAR 内是否存在平台相关的自定义 Native 密钥库 (.dll/.so) + CLibrary.class
 * 2. 检查 MANIFEST: Main-Class 为 io.xjar.boot.XJarLauncher 且无 XJar-* 头
 */
public class CustomEcbDetector {

    public static DetectionResult detect(File jarFile) {
        if (jarFile == null || !jarFile.isFile()) {
            return new DetectionResult(DecryptMode.STANDARD, "无法访问文件");
        }

        try (JarFile jar = new JarFile(jarFile)) {
            boolean hasNativeKeyLib = false;
            boolean hasCLibrary = false;
            boolean isXJarLauncher = false;
            boolean hasXJarHeaders = false;

            // 检查条目
            Enumeration<JarEntry> entries = jar.entries();
            while (entries.hasMoreElements()) {
                JarEntry entry = entries.nextElement();
                String name = entry.getName();

                // 检查平台相关目录下的自定义 Native 库
                if ((name.startsWith("win32-x86-64/") || name.startsWith("linux-x86-64/"))
                        && (name.endsWith(".dll") || name.endsWith(".so"))) {
                    hasNativeKeyLib = true;
                }
                // 检查 JNA CLibrary 接口 (自定义加密特征)
                if (name.endsWith("/CLibrary.class")) {
                    hasCLibrary = true;
                }
            }

            // 检查 MANIFEST
            Manifest manifest = jar.getManifest();
            if (manifest != null) {
                Attributes mainAttrs = manifest.getMainAttributes();
                String mainClass = mainAttrs.getValue("Main-Class");
                if ("io.xjar.boot.XJarLauncher".equals(mainClass)) {
                    isXJarLauncher = true;
                }
                if (mainAttrs.getValue("XJar-Algorithm") != null
                        || mainAttrs.getValue("XJar-Keysize") != null
                        || mainAttrs.getValue("XJar-Ivsize") != null
                        || mainAttrs.getValue("XJar-Password") != null) {
                    hasXJarHeaders = true;
                }
            }

            // 判断
            if (hasNativeKeyLib || hasCLibrary) {
                return new DetectionResult(DecryptMode.CUSTOM_ECB,
                    "检测到自定义加密特征: " + (hasNativeKeyLib ? "自定义Native密钥库 " : "")
                        + (hasCLibrary ? "CLibrary.class " : ""));
            }
            if (isXJarLauncher && !hasXJarHeaders) {
                return new DetectionResult(DecryptMode.CUSTOM_ECB,
                    "检测到自定义加密特征: XJar Launcher 且无 XJar 密钥头");
            }
            if (isXJarLauncher) {
                return new DetectionResult(DecryptMode.STANDARD,
                    "标准 XJar 加密 (检测到 XJar Launcher + XJar 密钥头)");
            }
            return new DetectionResult(DecryptMode.STANDARD,
                "未检测到 XJar 加密特征，将尝试标准模式");

        } catch (IOException e) {
            return new DetectionResult(DecryptMode.STANDARD, "检测失败: " + e.getMessage());
        }
    }

    public static class DetectionResult {
        private final DecryptMode mode;
        private final String reason;

        public DetectionResult(DecryptMode mode, String reason) {
            this.mode = mode;
            this.reason = reason;
        }

        public DecryptMode getMode() {
            return mode;
        }

        public String getReason() {
            return reason;
        }

        @Override
        public String toString() {
            return "[" + mode.getDisplayName() + "] " + reason;
        }
    }
}
