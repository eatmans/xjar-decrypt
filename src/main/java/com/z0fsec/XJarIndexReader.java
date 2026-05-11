package com.z0fsec;

import java.io.*;
import java.util.*;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * 读取 XJar 加密 JAR 中的索引文件 (XJAR-INF/INDEXES.IDX)。
 * <p>
 * XJar 加密后会在 JAR 中写入一个索引文件，记录哪些条目被加密了：
 * - 普通 JAR: XJAR-INF/INDEXES.IDX
 * - Spring Boot JAR: BOOT-INF/classes/XJAR-INF/INDEXES.IDX
 * <p>
 * 索引文件格式：每行一个被加密的条目路径，以 CRLF 分隔。
 */
public class XJarIndexReader {

    /** 索引文件名 */
    public static final String XJAR_INDEX_ENTRY = "XJAR-INF/INDEXES.IDX";
    /** Spring Boot 下的索引路径 */
    public static final String BOOT_INDEX_ENTRY = "BOOT-INF/classes/XJAR-INF/INDEXES.IDX";

    /**
     * 解析加密 JAR 的索引信息。
     *
     * @param jarFile 加密的 jar 文件
     * @return 索引信息，如果找不到索引文件则返回 null
     */
    public static XJarIndexInfo readIndex(File jarFile) {
        List<String> encryptedEntries = null;
        boolean isSpringBoot = false;
        String indexPath = null;

        try (JarFile jar = new JarFile(jarFile, false)) {
            // 先检查 Spring Boot 版本的索引
            JarEntry bootIndex = jar.getJarEntry(BOOT_INDEX_ENTRY);
            if (bootIndex != null) {
                indexPath = BOOT_INDEX_ENTRY;
                isSpringBoot = true;
                encryptedEntries = readIndexEntries(jar, bootIndex);
            }

            // 再检查普通版本的索引
            if (encryptedEntries == null) {
                JarEntry normalIndex = jar.getJarEntry(XJAR_INDEX_ENTRY);
                if (normalIndex != null) {
                    indexPath = XJAR_INDEX_ENTRY;
                    isSpringBoot = false;
                    encryptedEntries = readIndexEntries(jar, normalIndex);
                }
            }
        } catch (IOException e) {
            return null;
        }

        if (encryptedEntries == null) {
            return null;
        }

        return new XJarIndexInfo(indexPath, isSpringBoot, encryptedEntries);
    }

    /**
     * 从 JAR 中读取索引条目列表。
     */
    private static List<String> readIndexEntries(JarFile jar, JarEntry indexEntry) throws IOException {
        List<String> entries = new ArrayList<>();
        try (InputStream is = jar.getInputStream(indexEntry);
             BufferedReader reader = new BufferedReader(new InputStreamReader(is, "UTF-8"))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (!line.isEmpty()) {
                    entries.add(line);
                }
            }
        }
        return entries;
    }

    /**
     * 索引信息结果类。
     */
    public static class XJarIndexInfo {
        /** 索引文件在 JAR 中的路径 */
        private final String indexPath;
        /** 是否为 Spring Boot JAR */
        private final boolean springBoot;
        /** 被加密的条目列表 */
        private final List<String> encryptedEntries;

        public XJarIndexInfo(String indexPath, boolean springBoot, List<String> encryptedEntries) {
            this.indexPath = indexPath;
            this.springBoot = springBoot;
            this.encryptedEntries = Collections.unmodifiableList(encryptedEntries);
        }

        public String getIndexPath() {
            return indexPath;
        }

        public boolean isSpringBoot() {
            return springBoot;
        }

        public List<String> getEncryptedEntries() {
            return encryptedEntries;
        }

        /** 被加密条目数量 */
        public int getEncryptedCount() {
            return encryptedEntries.size();
        }

        /** 按目录分组统计 */
        public Map<String, Integer> getDirectoryStats() {
            Map<String, Integer> stats = new LinkedHashMap<>();
            for (String entry : encryptedEntries) {
                // 提取顶层路径
                String topDir;
                int firstSlash = entry.indexOf('/');
                if (firstSlash > 0) {
                    topDir = entry.substring(0, firstSlash + 1);
                } else {
                    topDir = "(root)";
                }
                stats.merge(topDir, 1, Integer::sum);
            }
            return stats;
        }

        /** 按文件后缀统计 */
        public Map<String, Integer> getExtensionStats() {
            Map<String, Integer> stats = new LinkedHashMap<>();
            for (String entry : encryptedEntries) {
                String ext;
                int dotIndex = entry.lastIndexOf('.');
                int slashIndex = entry.lastIndexOf('/');
                if (dotIndex > slashIndex) {
                    ext = entry.substring(dotIndex);
                } else {
                    ext = "(no ext)";
                }
                stats.merge(ext, 1, Integer::sum);
            }
            return stats;
        }
    }
}
