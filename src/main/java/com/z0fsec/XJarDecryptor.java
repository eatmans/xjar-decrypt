package com.z0fsec;

import io.xjar.XCryptos;
import io.xjar.XEntryFilter;
import io.xjar.boot.XBoot;
import io.xjar.filter.XMixEntryFilter;
import org.apache.commons.compress.archivers.jar.JarArchiveEntry;

import java.io.File;
import java.util.*;
import java.util.function.Consumer;

/**
 * XJar 解密核心逻辑。
 * <p>
 * 使用 xjar 库（com.github.core-lib:xjar）对被 XJar 加密的 jar/war 文件进行解密还原。
 * 支持通过 Ant 表达式 / 正则表达式 / 索引文件 过滤，选择性地跳过静态资源等不需要解密的条目。
 */
public class XJarDecryptor {

    /**
     * 常见静态资源 ANT 表达式（加密时通常不会加密这些文件）
     */
    public static final String[] DEFAULT_STATIC_ANT_PATTERNS = {
            "static/**",
            "public/**",
            "templates/**",
            "META-INF/resources/**",
            "**/*.html",
            "**/*.css",
            "**/*.js",
            "**/*.png",
            "**/*.jpg",
            "**/*.jpeg",
            "**/*.gif",
            "**/*.svg",
            "**/*.ico",
            "**/*.woff",
            "**/*.woff2",
            "**/*.ttf",
            "**/*.eot",
            "**/*.map",
            "**/*.xml",
            "**/*.properties",
            "**/*.yml",
            "**/*.yaml",
            "**/*.json",
    };

    /**
     * 解密（无过滤，解密所有条目，自动检测模式）
     */
    public static void decrypt(File encryptedFile, String outputDir, char[] password,
                               Consumer<String> logger) throws Exception {
        decrypt(encryptedFile, outputDir, password, null, DecryptMode.AUTO, logger);
    }

    /**
     * 解密（指定过滤器，自动检测模式）
     */
    public static void decrypt(File encryptedFile, String outputDir, char[] password,
                               XEntryFilter<JarArchiveEntry> filter,
                               Consumer<String> logger) throws Exception {
        decrypt(encryptedFile, outputDir, password, filter, DecryptMode.AUTO, logger);
    }

    /**
     * 解密一个被 XJar 加密的 jar 文件（支持模式选择）。
     *
     * @param encryptedFile 加密的 jar/war 文件
     * @param outputDir     输出目录
     * @param password      解密密码
     * @param filter        条目过滤器（可为 null，表示解密所有条目）
     * @param mode          解密模式
     * @param logger        日志回调（在后台线程中调用）
     */
    public static void decrypt(File encryptedFile, String outputDir, char[] password,
                               XEntryFilter<JarArchiveEntry> filter,
                               DecryptMode mode,
                               Consumer<String> logger) throws Exception {
        if (logger == null) logger = s -> {};

        // AUTO 模式：先检测
        DecryptMode actualMode = mode;
        if (mode == DecryptMode.AUTO) {
            CustomEcbDetector.DetectionResult detection = CustomEcbDetector.detect(encryptedFile);
            actualMode = detection.getMode();
            logger.accept("[*] 自动检测: " + detection.getReason());
        }

        if (actualMode == DecryptMode.CUSTOM_ECB) {
            decryptCustomEcb(encryptedFile, outputDir, new String(password), logger);
        } else {
            decryptStandard(encryptedFile, outputDir, password, filter, logger);
        }
    }

    /**
     * 标准 XJar 解密
     */
    private static void decryptStandard(File encryptedFile, String outputDir, char[] password,
                                        XEntryFilter<JarArchiveEntry> filter,
                                        Consumer<String> logger) throws Exception {
        logger.accept("[*] 正在读取加密文件: " + encryptedFile.getName());

        String fileName = encryptedFile.getName();
        String baseName = fileName.contains(".") ? fileName.substring(0, fileName.lastIndexOf('.')) : fileName;
        String extension = fileName.contains(".") ? fileName.substring(fileName.lastIndexOf('.')) : ".jar";
        String outputExtension = ".xjar".equalsIgnoreCase(extension) ? ".jar" : extension;
        String outputFileName = baseName + "-decrypted" + outputExtension;
        File outputFile = new File(outputDir, outputFileName);

        logger.accept("[*] 输出文件: " + outputFile.getAbsolutePath());
        if (filter != null) {
            logger.accept("[*] 已启用条目过滤");
        }
        logger.accept("[*] 正在解密，请稍候...");

        if (filter != null) {
            XBoot.decrypt(encryptedFile, outputFile, new String(password), filter);
        } else {
            XBoot.decrypt(encryptedFile, outputFile, new String(password));
        }

        logger.accept("[+] 文件解密成功: " + outputFile.getAbsolutePath());
        long sizeMB = outputFile.length() / (1024 * 1024);
        long sizeKB = outputFile.length() / 1024;
        if (sizeMB > 0) {
            logger.accept("[+] 输出文件大小: " + sizeMB + " MB");
        } else {
            logger.accept("[+] 输出文件大小: " + sizeKB + " KB");
        }
    }

    /**
     * 自定义ECB模式解密
     */
    private static void decryptCustomEcb(File encryptedFile, String outputDir, String password,
                                       Consumer<String> logger) throws Exception {
        String fileName = encryptedFile.getName();
        String baseName = fileName.contains(".") ? fileName.substring(0, fileName.lastIndexOf('.')) : fileName;
        String extension = fileName.contains(".") ? fileName.substring(fileName.lastIndexOf('.')) : ".jar";
        String outputFileName = baseName + "-decrypted" + extension;
        File outputFile = new File(outputDir, outputFileName);

        CustomEcbDecryptor.decrypt(encryptedFile, outputFile, password, logger);
    }

    /**
     * 根据用户在 GUI 中的选择构建过滤器。
     *
     * @param skipStatic      是否跳过静态文件
     * @param customAntFilter 自定义 ANT 排除表达式（逗号分隔，可为空）
     * @return 构建好的过滤器，或 null（如果不需要过滤）
     */
    public static XEntryFilter<JarArchiveEntry> buildFilter(boolean skipStatic, String customAntFilter) {
        List<XEntryFilter<JarArchiveEntry>> excludeFilters = new ArrayList<>();

        if (skipStatic) {
            for (String pattern : DEFAULT_STATIC_ANT_PATTERNS) {
                excludeFilters.add(XCryptos.ant(pattern));
            }
        }

        if (customAntFilter != null && !customAntFilter.trim().isEmpty()) {
            String[] patterns = customAntFilter.split("[,;，；\\n]+");
            for (String pattern : patterns) {
                pattern = pattern.trim();
                if (!pattern.isEmpty()) {
                    excludeFilters.add(XCryptos.ant(pattern));
                }
            }
        }

        if (excludeFilters.isEmpty()) {
            return null;
        }

        XMixEntryFilter<JarArchiveEntry> anyExclude = XCryptos.or();
        for (XEntryFilter<JarArchiveEntry> f : excludeFilters) {
            anyExclude.add(f);
        }
        return XCryptos.not(anyExclude);
    }

    /**
     * 根据索引文件中记录的加密条目构建过滤器。
     * 只解密索引文件中列出的条目（精确匹配）。
     *
     * @param indexInfo 索引信息
     * @return 构建好的过滤器
     */
    public static XEntryFilter<JarArchiveEntry> buildIndexBasedFilter(XJarIndexReader.XJarIndexInfo indexInfo) {
        if (indexInfo == null || indexInfo.getEncryptedEntries().isEmpty()) {
            return null;
        }

        Set<String> encryptedSet = new LinkedHashSet<>(indexInfo.getEncryptedEntries());

        return entry -> {
            String name = entry.getName();
            // Spring Boot 索引记录的是 BOOT-INF/classes/ 下的相对路径
            // 需要处理路径匹配
            return encryptedSet.contains(name);
        };
    }
}
