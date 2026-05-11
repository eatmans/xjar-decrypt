package com.z0fsec;

import io.xjar.XEntryFilter;
import org.apache.commons.compress.archivers.jar.JarArchiveEntry;

import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

/**
 * XJar 解密工具 - 命令行模式
 * <p>
 * 用法:
 *   java -jar xjar-decrypt.jar <加密文件或目录> <密码> [选项]
 *   java -jar xjar-decrypt.jar                            # 无参数启动 GUI
 * <p>
 * 选项:
 *   -o, --output <目录>        输出目录（默认: 源文件同目录）
 *   -m, --mode <模式>          解密模式: standard / custom / auto (默认: auto)
 *   -s, --skip-static          跳过静态文件（html/css/js/png 等）
 *   -i, --use-index            仅解密索引 (XJAR-INF/INDEXES.IDX) 中记录的条目
 *   -e, --exclude <表达式>     ANT 风格排除表达式，逗号分隔
 *   -a, --analyze              仅分析索引文件，不解密
 *   -h, --help                 显示帮助
 */
public class XJarCLI {

    private static final String[] JAR_EXTENSIONS = {".jar", ".war", ".xjar"};

    public static void run(String[] args) {
        if (args.length == 0 || hasFlag(args, "-h", "--help")) {
            printUsage();
            return;
        }

        // ---- 解析位置参数 ----
        String sourcePath = null;
        String password = null;

        List<String> positional = new ArrayList<>();
        for (String arg : args) {
            if (!arg.startsWith("-")) {
                positional.add(arg);
            }
        }

        if (positional.size() >= 1) sourcePath = positional.get(0);
        if (positional.size() >= 2) password = positional.get(1);

        if (sourcePath == null) {
            System.err.println("[!] 错误: 未指定加密文件/目录路径");
            printUsage();
            return;
        }

        // ---- 解析选项 ----
        String outputDir = getOption(args, "-o", "--output");
        boolean skipStatic = hasFlag(args, "-s", "--skip-static");
        boolean useIndex = hasFlag(args, "-i", "--use-index");
        String excludeAnt = getOption(args, "-e", "--exclude");
        boolean analyzeOnly = hasFlag(args, "-a", "--analyze");
        String modeStr = getOption(args, "-m", "--mode");
        DecryptMode mode = DecryptMode.fromString(modeStr);

        File source = new File(sourcePath);
        if (!source.exists()) {
            System.err.println("[!] 错误: 路径不存在: " + sourcePath);
            return;
        }

        // ---- 分析模式 ----
        if (analyzeOnly) {
            if (source.isDirectory()) {
                File[] files = listJarFiles(source);
                for (File f : files) {
                    doAnalyze(f);
                    System.out.println();
                }
            } else if (source.isFile()) {
                doAnalyze(source);
            }
            return;
        }

        // ---- 解密模式 ----
        if (password == null) {
            System.err.println("[!] 错误: 未指定解密密码");
            printUsage();
            return;
        }

        // 默认输出目录
        if (outputDir == null || outputDir.isEmpty()) {
            outputDir = source.isDirectory() ? source.getAbsolutePath() : source.getParent();
        }

        // 自定义ECB模式警告
        if (mode == DecryptMode.CUSTOM_ECB && (skipStatic || useIndex || (excludeAnt != null && !excludeAnt.isEmpty()))) {
            log("[!] 提示: 自定义ECB模式不支持过滤选项 (-s/-i/-e)，这些选项将被忽略");
        }

        // ---- 批量/单文件处理 ----
        if (source.isDirectory()) {
            doBatchDecrypt(source, outputDir, password, mode, skipStatic, useIndex, excludeAnt);
        } else {
            doSingleDecrypt(source, outputDir, password, mode, skipStatic, useIndex, excludeAnt);
        }
    }

    private static void doSingleDecrypt(File sourceFile, String outputDir, String password,
                                        DecryptMode mode, boolean skipStatic, boolean useIndex, String excludeAnt) {
        // 构建过滤器（仅标准模式生效）
        XEntryFilter<JarArchiveEntry> filter = buildFilter(sourceFile, mode, skipStatic, useIndex, excludeAnt);

        try {
            log("[*] 源文件: " + sourceFile.getAbsolutePath());
            log("[*] 输出目录: " + outputDir);
            log("[*] 解密模式: " + mode.getDisplayName());
            XJarDecryptor.decrypt(sourceFile, outputDir, password.toCharArray(), filter, mode, XJarCLI::log);
            log("[+] 完成!");
        } catch (Exception e) {
            System.err.println("[!] 解密失败: " + e.getMessage());
            e.printStackTrace();
        }
    }

    private static void doBatchDecrypt(File sourceDir, String outputDir, String password,
                                       DecryptMode mode, boolean skipStatic, boolean useIndex, String excludeAnt) {
        File[] jarFiles = listJarFiles(sourceDir);

        if (jarFiles.length == 0) {
            log("[!] 目录中没有找到 .jar / .war / .xjar 文件: " + sourceDir.getAbsolutePath());
            return;
        }

        log("[*] 批量解密模式");
        log("[*] 扫描目录: " + sourceDir.getAbsolutePath());
        log("[*] 找到 " + jarFiles.length + " 个 JAR 文件");
        log("[*] 解密模式: " + mode.getDisplayName());
        log("[*] 输出目录: " + outputDir);
        log("========================================");
        System.out.println();

        int success = 0;
        int failed = 0;

        for (int i = 0; i < jarFiles.length; i++) {
            File f = jarFiles[i];
            log(String.format("[%d/%d] %s", i + 1, jarFiles.length, f.getName()));
            log("----------------------------------------");

            try {
                XEntryFilter<JarArchiveEntry> filter = buildFilter(f, mode, skipStatic, useIndex, excludeAnt);
                XJarDecryptor.decrypt(f, outputDir, password.toCharArray(), filter, mode, XJarCLI::log);
                log("[+] 成功");
                success++;
            } catch (Exception e) {
                log("[!] 失败: " + e.getMessage());
                failed++;
            }
            log("");
        }

        log("========================================");
        log(String.format("[*] 批量解密完成! 成功: %d, 失败: %d, 总计: %d", success, failed, jarFiles.length));
    }

    private static XEntryFilter<JarArchiveEntry> buildFilter(File sourceFile, DecryptMode mode,
                                                              boolean skipStatic, boolean useIndex, String excludeAnt) {
        if (mode == DecryptMode.CUSTOM_ECB) return null;

        XEntryFilter<JarArchiveEntry> filter = null;
        if (useIndex) {
            XJarIndexReader.XJarIndexInfo indexInfo = XJarIndexReader.readIndex(sourceFile);
            if (indexInfo != null) {
                log("[+] 找到索引文件，加密条目数: " + indexInfo.getEncryptedCount());
                filter = XJarDecryptor.buildIndexBasedFilter(indexInfo);
            } else {
                log("[!] 未找到索引文件，将解密全部条目");
            }
        } else if (skipStatic || (excludeAnt != null && !excludeAnt.isEmpty())) {
            filter = XJarDecryptor.buildFilter(skipStatic, excludeAnt);
        }
        return filter;
    }

    private static File[] listJarFiles(File dir) {
        File[] files = dir.listFiles((d, name) -> {
            String lower = name.toLowerCase();
            for (String ext : JAR_EXTENSIONS) {
                if (lower.endsWith(ext)) return true;
            }
            return false;
        });
        return files != null ? files : new File[0];
    }

    // ---- 分析索引 ----

    private static void doAnalyze(File sourceFile) {
        log("[*] 正在分析: " + sourceFile.getName());

        XJarIndexReader.XJarIndexInfo indexInfo = XJarIndexReader.readIndex(sourceFile);
        if (indexInfo == null) {
            log("[!] 未找到索引文件 (XJAR-INF/INDEXES.IDX)");
            log("[!] 该文件可能不是 XJar 加密的，或索引文件已被移除");
            return;
        }

        log("[+] 找到索引文件: " + indexInfo.getIndexPath());
        log("[+] JAR 类型: " + (indexInfo.isSpringBoot() ? "Spring Boot" : "普通 JAR"));
        log("[+] 加密条目数量: " + indexInfo.getEncryptedCount());

        log("");
        log("--- 目录分布 ---");
        indexInfo.getDirectoryStats().forEach((dir, count) ->
                log(String.format("  %-50s %d 个文件", dir, count)));

        log("");
        log("--- 文件类型分布 ---");
        indexInfo.getExtensionStats().forEach((ext, count) ->
                log(String.format("  %-10s %d 个", ext, count)));

        log("");
        log("--- 加密条目列表 ---");
        for (int i = 0; i < indexInfo.getEncryptedEntries().size(); i++) {
            log(String.format("  %4d. %s", i + 1, indexInfo.getEncryptedEntries().get(i)));
        }
    }

    // ---- 工具方法 ----

    private static void log(String msg) {
        System.out.println(msg);
    }

    private static boolean hasFlag(String[] args, String... flags) {
        for (String arg : args) {
            for (String flag : flags) {
                if (flag.equals(arg)) return true;
            }
        }
        return false;
    }

    private static String getOption(String[] args, String shortOpt, String longOpt) {
        for (int i = 0; i < args.length - 1; i++) {
            if (shortOpt.equals(args[i]) || longOpt.equals(args[i])) {
                return args[i + 1];
            }
        }
        return null;
    }

    private static void printUsage() {
        log("""
                XJar 解密工具 v1.0 By EatMans@RizSec 
                ==================

                用法:
                  java -jar xjar-decrypt.jar <文件或目录> <密码> [选项]
                  java -jar xjar-decrypt.jar                          # 无参数启动 GUI

                位置参数:
                  <文件或目录>              被加密的 jar/war/xjar 文件，或包含多个 jar 的目录
                  <密码>                    解密密码

                选项:
                  -o, --output <目录>      输出目录（默认: 源文件同目录 / 批量时为源目录）
                  -m, --mode <模式>        解密模式: standard / custom / auto (默认: auto)
                                           standard  - 标准 XJar (AES/CBC)
                                           custom    - 自定义ECB模式 (AES/ECB)
                                           auto      - 自动检测
                  -s, --skip-static        跳过静态文件（html/css/js/png/yml/json 等）
                                           仅标准模式生效
                  -i, --use-index          仅解密索引 (XJAR-INF/INDEXES.IDX) 中记录的条目
                                           仅标准模式生效
                  -e, --exclude <表达式>   ANT 风格排除表达式，逗号分隔
                                           例如: "lib/**,**/*.txt"
                                           仅标准模式生效
                  -a, --analyze            仅分析索引文件，不解密
                  -h, --help               显示此帮助

                示例:
                  # 单文件解密（自动检测模式）
                  java -jar xjar-decrypt.jar app.jar mypassword

                  # 批量解密整个目录
                  java -jar xjar-decrypt.jar /path/to/jars mypassword

                  # 使用自定义ECB模式
                  java -jar xjar-decrypt.jar app.jar mypassword -m custom

                  # 批量解密并输出到指定目录
                  java -jar xjar-decrypt.jar /path/to/jars mypassword -o /tmp/output

                  # 仅解密索引中的条目（标准模式）
                  java -jar xjar-decrypt.jar app.jar mypassword -i

                  # 跳过静态文件 + 自定义排除（标准模式）
                  java -jar xjar-decrypt.jar app.jar mypassword -s -e "lib/**,**/*.xml"

                  # 批量分析目录下所有 JAR 的索引
                  java -jar xjar-decrypt.jar /path/to/jars -a

                  # 仅分析单个文件索引（不需要密码）
                  java -jar xjar-decrypt.jar app.jar -a
                """);
    }
}
