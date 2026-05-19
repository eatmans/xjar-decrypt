package com.z0fsec;

import com.formdev.flatlaf.FlatLaf;
import com.formdev.flatlaf.util.SystemFileChooser;
import io.xjar.XEntryFilter;
import org.apache.commons.compress.archivers.jar.JarArchiveEntry;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.awt.*;
import java.io.File;
import java.util.List;
import java.util.Map;

public class XJarDecryptGUI extends JFrame {

    private JTextField sourceField;
    private JPasswordField passwordField;
    private JTextField outputDirField;
    private JCheckBox skipStaticCheckbox;
    private JCheckBox useIndexFilterCheckbox;
    private JTextField antFilterField;
    private JTextArea logArea;
    private JProgressBar progressBar;
    private JButton decryptBtn;
    private JButton cancelBtn;
    private JButton analyzeBtn;
    private JTable indexTable;
    private IndexTableModel indexTableModel;
    private JComboBox<DecryptMode> modeComboBox;

    private SwingWorker<Void, String> currentWorker;
    private XJarIndexReader.XJarIndexInfo currentIndexInfo;

    public XJarDecryptGUI() {
        initUI();
    }

    private void initTheme() {
        try {
            String theme = "com.formdev.flatlaf.FlatLightLaf";
            FlatLaf laf = (FlatLaf) Class.forName(theme).getDeclaredConstructor().newInstance();
            UIManager.setLookAndFeel(laf);
        } catch (Exception e) {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ex) {
                ex.printStackTrace();
            }
        }
    }

    private void initUI() {
        initTheme();

        setTitle("XJar 解密工具 v1.0 by EATMANS https://github.com/eatmans/xjar-decrypt");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(880, 720);
        setMinimumSize(new Dimension(780, 620));
        setLocationRelativeTo(null);

        // ---- Main panel ----
        JPanel mainPanel = new JPanel(new BorderLayout(8, 8));
        mainPanel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        // ---- Top form ----
        JPanel formPanel = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.fill = GridBagConstraints.HORIZONTAL;

        // Row 0: Source JAR / Directory
        gbc.gridx = 0; gbc.gridy = 0; gbc.weightx = 0;
        formPanel.add(new JLabel("源文件/目录:"), gbc);

        gbc.gridx = 1; gbc.weightx = 1;
        sourceField = new JTextField();
        sourceField.setToolTipText("选择被加密的 jar/war/xjar 文件，或包含多个 jar 的目录");
        formPanel.add(sourceField, gbc);

        gbc.gridx = 2; gbc.weightx = 0;
        JPanel srcBtnPanel = new JPanel(new FlowLayout(FlowLayout.CENTER, 2, 0));
        JButton browseSrcBtn = new JButton("浏览文件");
        browseSrcBtn.addActionListener(e -> browseSourceFile());
        srcBtnPanel.add(browseSrcBtn);
        JButton browseDirBtn = new JButton("浏览目录");
        browseDirBtn.setToolTipText("选择包含多个 JAR 文件的目录，进行批量解密");
        browseDirBtn.addActionListener(e -> browseSourceDir());
        srcBtnPanel.add(browseDirBtn);
        formPanel.add(srcBtnPanel, gbc);

        // Row 1: Password
        gbc.gridx = 0; gbc.gridy = 1; gbc.weightx = 0;
        formPanel.add(new JLabel("解密密码:"), gbc);

        gbc.gridx = 1; gbc.weightx = 1;
        passwordField = new JPasswordField();
        passwordField.setToolTipText("输入 XJar 加密时设置的密码");
        formPanel.add(passwordField, gbc);

        gbc.gridx = 2; gbc.weightx = 0;
        JButton togglePwdBtn = new JButton("显示");
        togglePwdBtn.addActionListener(e -> {
            if (passwordField.getEchoChar() != 0) {
                passwordField.setEchoChar((char) 0);
                togglePwdBtn.setText("隐藏");
            } else {
                passwordField.setEchoChar('\u2022');
                togglePwdBtn.setText("显示");
            }
        });
        formPanel.add(togglePwdBtn, gbc);

        // Row 2: Output directory
        gbc.gridx = 0; gbc.gridy = 2; gbc.weightx = 0;
        formPanel.add(new JLabel("输出目录:"), gbc);

        gbc.gridx = 1; gbc.weightx = 1;
        outputDirField = new JTextField();
        outputDirField.setToolTipText("解密后的文件保存位置（默认为源文件同目录）");
        formPanel.add(outputDirField, gbc);

        gbc.gridx = 2; gbc.weightx = 0;
        JButton browseOutBtn = new JButton("浏览...");
        browseOutBtn.addActionListener(e -> browseOutputDir());
        formPanel.add(browseOutBtn, gbc);

        // Row 3: Decrypt mode
        gbc.gridx = 0; gbc.gridy = 3; gbc.weightx = 0;
        formPanel.add(new JLabel("解密模式:"), gbc);

        gbc.gridx = 1; gbc.weightx = 1;
        modeComboBox = new JComboBox<>(DecryptMode.values());
        modeComboBox.setSelectedItem(DecryptMode.AUTO);
        modeComboBox.setToolTipText("标准模式 (AES/CBC) / 自定义ECB模式 (AES/ECB) / 自动检测");
        modeComboBox.addActionListener(e -> onModeChanged());
        formPanel.add(modeComboBox, gbc);

        gbc.gridx = 2; gbc.weightx = 0;
        // placeholder for alignment
        formPanel.add(new JLabel(""), gbc);

        // Row 4: Filter options
        gbc.gridx = 0; gbc.gridy = 4; gbc.weightx = 0;
        formPanel.add(new JLabel("过滤选项:"), gbc);

        gbc.gridx = 1; gbc.gridwidth = 2; gbc.weightx = 1;
        JPanel filterPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));

        skipStaticCheckbox = new JCheckBox("跳过静态文件");
        skipStaticCheckbox.setToolTipText("跳过 static/、templates/ 等未被加密的资源");
        filterPanel.add(skipStaticCheckbox);

        useIndexFilterCheckbox = new JCheckBox("仅解密索引中记录的条目");
        useIndexFilterCheckbox.setToolTipText("根据 XJAR-INF/INDEXES.IDX 中记录的条目列表过滤");
        useIndexFilterCheckbox.setEnabled(false);
        filterPanel.add(useIndexFilterCheckbox);

        formPanel.add(filterPanel, gbc);
        gbc.gridwidth = 1;

        // Row 5: Custom ANT filter
        gbc.gridx = 0; gbc.gridy = 5; gbc.weightx = 0;
        formPanel.add(new JLabel("排除表达式:"), gbc);

        gbc.gridx = 1; gbc.weightx = 1;
        antFilterField = new JTextField();
        antFilterField.setToolTipText("ANT 表达式排除不需要解密的条目，逗号分隔。例如: lib/**, **/*.txt");
        formPanel.add(antFilterField, gbc);

        gbc.gridx = 2; gbc.weightx = 0;
        JButton helpBtn = new JButton("帮助");
        helpBtn.addActionListener(e -> showFilterHelp());
        formPanel.add(helpBtn, gbc);

        // Row 6: Analyze button
        gbc.gridx = 0; gbc.gridy = 6; gbc.weightx = 0;
        formPanel.add(new JLabel("索引分析:"), gbc);

        gbc.gridx = 1; gbc.gridwidth = 2; gbc.weightx = 1;
        analyzeBtn = new JButton("分析加密索引 (XJAR-INF/INDEXES.IDX)");
        analyzeBtn.setToolTipText("读取加密 JAR 中的索引文件，查看哪些条目被加密了");
        analyzeBtn.addActionListener(e -> analyzeIndex());
        formPanel.add(analyzeBtn, gbc);
        gbc.gridwidth = 1;

        mainPanel.add(formPanel, BorderLayout.NORTH);

        // ---- Center: split between index table and log ----
        JSplitPane centerSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);

        // Index table
        indexTableModel = new IndexTableModel();
        indexTable = new JTable(indexTableModel);
        indexTable.setFillsViewportHeight(true);
        indexTable.setRowHeight(20);
        indexTable.getColumnModel().getColumn(0).setPreferredWidth(500);
        indexTable.getColumnModel().getColumn(1).setPreferredWidth(80);
        JScrollPane indexScrollPane = new JScrollPane(indexTable);
        indexScrollPane.setBorder(BorderFactory.createTitledBorder("加密条目列表（来自索引文件）"));
        indexScrollPane.setPreferredSize(new Dimension(0, 160));
        centerSplit.setTopComponent(indexScrollPane);

        // Log area
        logArea = new JTextArea();
        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 13));
        logArea.setLineWrap(true);
        logArea.setWrapStyleWord(true);
        JScrollPane logScrollPane = new JScrollPane(logArea);
        logScrollPane.setBorder(BorderFactory.createTitledBorder("日志"));
        centerSplit.setBottomComponent(logScrollPane);

        centerSplit.setResizeWeight(0.35);
        mainPanel.add(centerSplit, BorderLayout.CENTER);

        // ---- Bottom bar ----
        JPanel bottomPanel = new JPanel(new BorderLayout(8, 4));

        progressBar = new JProgressBar();
        progressBar.setIndeterminate(true);
        progressBar.setVisible(false);
        bottomPanel.add(progressBar, BorderLayout.NORTH);

        JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 4));
        cancelBtn = new JButton("取消");
        cancelBtn.setEnabled(false);
        cancelBtn.addActionListener(e -> cancelDecryption());
        btnPanel.add(cancelBtn);

        decryptBtn = new JButton("开始解密");
        decryptBtn.setFont(decryptBtn.getFont().deriveFont(Font.BOLD));
        decryptBtn.addActionListener(e -> startDecryption());
        btnPanel.add(decryptBtn);

        bottomPanel.add(btnPanel, BorderLayout.EAST);
        mainPanel.add(bottomPanel, BorderLayout.SOUTH);

        setContentPane(mainPanel);
    }

    // ---- Index analysis ----

    private void analyzeIndex() {
        String sourcePath = sourceField.getText().trim();
        if (sourcePath.isEmpty()) {
            JOptionPane.showMessageDialog(this, "请先选择加密的 JAR 文件", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }

        File sourceFile = new File(sourcePath);
        if (!sourceFile.exists() || !sourceFile.isFile()) {
            JOptionPane.showMessageDialog(this, "文件不存在:\n" + sourcePath, "错误", JOptionPane.ERROR_MESSAGE);
            return;
        }

        logArea.setText("");
        appendLog("[*] 正在分析: " + sourceFile.getName());

        XJarIndexReader.XJarIndexInfo indexInfo = XJarIndexReader.readIndex(sourceFile);
        currentIndexInfo = indexInfo;

        if (indexInfo == null) {
            appendLog("[!] 未找到索引文件 (XJAR-INF/INDEXES.IDX)");
            appendLog("[!] 该文件可能不是 XJar 加密的，或索引文件已被移除");
            indexTableModel.setData(null);
            useIndexFilterCheckbox.setEnabled(false);
            useIndexFilterCheckbox.setSelected(false);
            return;
        }

        appendLog("[+] 找到索引文件: " + indexInfo.getIndexPath());
        appendLog("[+] JAR 类型: " + (indexInfo.isSpringBoot() ? "Spring Boot" : "普通 JAR"));
        appendLog("[+] 加密条目数量: " + indexInfo.getEncryptedCount());

        // Directory stats
        appendLog("[*] --- 目录分布 ---");
        Map<String, Integer> dirStats = indexInfo.getDirectoryStats();
        for (Map.Entry<String, Integer> e : dirStats.entrySet()) {
            appendLog("    " + e.getKey() + " : " + e.getValue() + " 个文件");
        }

        // Extension stats
        appendLog("[*] --- 文件类型分布 ---");
        Map<String, Integer> extStats = indexInfo.getExtensionStats();
        for (Map.Entry<String, Integer> e : extStats.entrySet()) {
            appendLog("    " + e.getKey() + " : " + e.getValue() + " 个");
        }

        // Update table
        indexTableModel.setData(indexInfo.getEncryptedEntries());

        // Enable index-based filter checkbox
        useIndexFilterCheckbox.setEnabled(true);
        useIndexFilterCheckbox.setSelected(true);

        appendLog("[+] 索引分析完成，已自动启用「仅解密索引中记录的条目」");
    }

    // ---- Help dialog ----

    private void showFilterHelp() {
        String help = """
                <html><body style='width: 440px; font-family: sans-serif; font-size: 12px;'>
                <h3>过滤选项说明</h3>

                <b>1. 跳过静态文件</b><br>
                勾选后将跳过以下未被 XJar 加密的静态资源：<br>
                <code>static/**, templates/**, public/**, META-INF/resources/**</code><br>
                以及 <code>.html .css .js .png .jpg .svg .woff .ttf .xml .properties .yml .json</code> 等文件。<br><br>

                <b>2. 仅解密索引中记录的条目</b><br>
                XJar 加密时会在 <code>XJAR-INF/INDEXES.IDX</code> 中记录被加密的文件列表。<br>
                点击「分析加密索引」按钮后自动填充，只解密索引中列出的条目。<br><br>

                <b>3. 排除表达式（ANT 风格）</b><br>
                使用 ANT 路径表达式排除不需要解密的条目，多个表达式用逗号分隔。<br><br>

                <b>通配符：</b><br>
                <code>*</code> &mdash; 匹配任意字符（不含 /）<br>
                <code>**</code> &mdash; 匹配任意多级目录<br>
                <code>?</code> &mdash; 匹配单个字符<br><br>

                <b>示例：</b><br>
                <code>lib/**</code> &mdash; 排除 lib 目录<br>
                <code>**/*.txt</code> &mdash; 排除所有 .txt<br>
                <code>com/example/config/**</code> &mdash; 排除指定包
                </body></html>
                """;
        JOptionPane.showMessageDialog(this, help, "过滤选项帮助", JOptionPane.INFORMATION_MESSAGE);
    }

    // ---- Mode handling ----

    private void onModeChanged() {
        DecryptMode mode = (DecryptMode) modeComboBox.getSelectedItem();
        if (mode == null) return;

        boolean isCustomEcb = (mode == DecryptMode.CUSTOM_ECB);
        skipStaticCheckbox.setEnabled(!isCustomEcb);
        useIndexFilterCheckbox.setEnabled(!isCustomEcb && currentIndexInfo != null);
        antFilterField.setEnabled(!isCustomEcb);
        analyzeBtn.setEnabled(!isCustomEcb);
    }

    // ---- File choosers ----

    private void browseSourceFile() {
        SystemFileChooser chooser = new SystemFileChooser();
        SystemFileChooser.FileNameExtensionFilter filter = new SystemFileChooser.FileNameExtensionFilter("加密文件 (*.jar, *.war, *.xjar)", "jar", "war", "xjar");
        chooser.setFileFilter(filter);
        chooser.setFileSelectionMode(JFileChooser.FILES_ONLY);
        if (!sourceField.getText().isEmpty()) {
            File existing = new File(sourceField.getText());
            if (existing.isFile()) chooser.setCurrentDirectory(existing.getParentFile());
            else chooser.setCurrentDirectory(existing);
        }
        int result = chooser.showOpenDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            sourceField.setText(chooser.getSelectedFile().getAbsolutePath());
            if (outputDirField.getText().isEmpty()) {
                outputDirField.setText(chooser.getSelectedFile().getParent());
            }
            resetIndexState();
            autoDetectMode(chooser.getSelectedFile());
        }
    }

    private void browseSourceDir() {
        SystemFileChooser chooser = new SystemFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (!sourceField.getText().isEmpty()) {
            File existing = new File(sourceField.getText());
            chooser.setCurrentDirectory(existing.isDirectory() ? existing : existing.getParentFile());
        }
        int result = chooser.showOpenDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            sourceField.setText(chooser.getSelectedFile().getAbsolutePath());
            if (outputDirField.getText().isEmpty()) {
                outputDirField.setText(chooser.getSelectedFile().getAbsolutePath());
            }
            resetIndexState();
            // 批量模式下对目录中的第一个 jar 进行检测
            File[] jarFiles = listJarFiles(chooser.getSelectedFile());
            if (jarFiles.length > 0) {
                autoDetectMode(jarFiles[0]);
                appendLog("[*] 目录中发现 " + jarFiles.length + " 个 JAR 文件，将批量解密");
            } else {
                appendLog("[!] 目录中没有找到 JAR 文件");
            }
        }
    }

    private void resetIndexState() {
        currentIndexInfo = null;
        indexTableModel.setData(null);
        useIndexFilterCheckbox.setEnabled(false);
        useIndexFilterCheckbox.setSelected(false);
    }

    private static File[] listJarFiles(File dir) {
        String[] exts = {".jar", ".war", ".xjar"};
        File[] files = dir.listFiles((d, name) -> {
            String lower = name.toLowerCase();
            for (String ext : exts) {
                if (lower.endsWith(ext)) return true;
            }
            return false;
        });
        return files != null ? files : new File[0];
    }

    private void autoDetectMode(File file) {
        CustomEcbDetector.DetectionResult detection = CustomEcbDetector.detect(file);
        modeComboBox.setSelectedItem(detection.getMode());
        appendLog("[*] 自动检测: " + detection.getReason());
    }

    private void browseOutputDir() {
        SystemFileChooser chooser = new SystemFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        int result = chooser.showOpenDialog(this);
        if (result == JFileChooser.APPROVE_OPTION) {
            outputDirField.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    // ---- Decryption ----

    private void startDecryption() {
        String sourcePath = sourceField.getText().trim();
        String password = new String(passwordField.getPassword());
        String outputDir = outputDirField.getText().trim();
        boolean skipStatic = skipStaticCheckbox.isSelected();
        boolean useIndexFilter = useIndexFilterCheckbox.isSelected();
        String customAnt = antFilterField.getText().trim();

        if (sourcePath.isEmpty()) {
            JOptionPane.showMessageDialog(this, "请选择要解密的 JAR 文件或目录", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (password.isEmpty()) {
            JOptionPane.showMessageDialog(this, "请输入解密密码", "提示", JOptionPane.WARNING_MESSAGE);
            return;
        }

        File source = new File(sourcePath);
        if (!source.exists()) {
            JOptionPane.showMessageDialog(this, "路径不存在:\n" + sourcePath, "错误", JOptionPane.ERROR_MESSAGE);
            return;
        }

        boolean isDirectory = source.isDirectory();
        if (!isDirectory && !source.isFile()) {
            JOptionPane.showMessageDialog(this, "无效的路径:\n" + sourcePath, "错误", JOptionPane.ERROR_MESSAGE);
            return;
        }

        if (outputDir.isEmpty()) {
            outputDir = isDirectory ? sourcePath : source.getParent();
            outputDirField.setText(outputDir);
        }

        final String finalOutputDir = outputDir;
        DecryptMode selectedMode = (DecryptMode) modeComboBox.getSelectedItem();
        if (selectedMode == null) selectedMode = DecryptMode.AUTO;

        // Build filter (only for standard mode, single file)
        XEntryFilter<JarArchiveEntry> tempFilter = null;
        if (!isDirectory && selectedMode != DecryptMode.CUSTOM_ECB) {
            if (useIndexFilter && currentIndexInfo != null) {
                tempFilter = XJarDecryptor.buildIndexBasedFilter(currentIndexInfo);
            } else if (skipStatic || !customAnt.isEmpty()) {
                tempFilter = XJarDecryptor.buildFilter(skipStatic, customAnt);
            }
        }
        final XEntryFilter<JarArchiveEntry> filter = tempFilter;

        logArea.setText("");
        appendLog("[*] 解密模式: " + selectedMode.getDisplayName());

        if (isDirectory) {
            File[] jarFiles = listJarFiles(source);
            if (jarFiles.length == 0) {
                JOptionPane.showMessageDialog(this, "目录中没有找到 JAR 文件:\n" + sourcePath, "错误", JOptionPane.ERROR_MESSAGE);
                return;
            }
            appendLog("[*] 批量解密模式");
            appendLog("[*] 扫描目录: " + sourcePath);
            appendLog("[*] 找到 " + jarFiles.length + " 个 JAR 文件");
            appendLog("[*] 输出目录: " + finalOutputDir);
            appendLog("========================================");
            startBatchDecryption(jarFiles, finalOutputDir, password, selectedMode, skipStatic, customAnt);
        } else {
            appendLog("[*] 源文件: " + sourcePath);
            appendLog("[*] 输出目录: " + finalOutputDir);

            if (filter != null && selectedMode != DecryptMode.CUSTOM_ECB) {
                if (useIndexFilter && currentIndexInfo != null) {
                    appendLog("[*] 过滤模式: 仅解密索引中的 " + currentIndexInfo.getEncryptedCount() + " 个条目");
                } else {
                    appendLog("[*] 跳过静态文件: " + (skipStatic ? "是" : "否"));
                    if (!customAnt.isEmpty()) {
                        appendLog("[*] 自定义排除: " + customAnt);
                    }
                }
            } else if (selectedMode == DecryptMode.CUSTOM_ECB) {
                appendLog("[*] 过滤: 自定义ECB模式不支持过滤，解密全部条目");
            } else {
                appendLog("[*] 过滤模式: 解密全部条目");
            }
            appendLog("[*] 开始解密...");
            startSingleDecryption(source, finalOutputDir, password, filter, selectedMode);
        }
    }

    private void startSingleDecryption(File sourceFile, String outputDir, String password,
                                       XEntryFilter<JarArchiveEntry> filter, DecryptMode mode) {
        setUILocked(true);

        currentWorker = new SwingWorker<Void, String>() {
            @Override
            protected Void doInBackground() throws Exception {
                try {
                    XJarDecryptor.decrypt(sourceFile, outputDir, password.toCharArray(), filter, mode, this::publish);
                } catch (Exception e) {
                    publish("[!] 解密失败: " + e.getMessage());
                    throw e;
                }
                return null;
            }

            @Override
            protected void process(List<String> chunks) {
                for (String msg : chunks) appendLog(msg);
            }

            @Override
            protected void done() {
                setUILocked(false);
                try {
                    get();
                    appendLog("[+] 解密完成!");
                    JOptionPane.showMessageDialog(XJarDecryptGUI.this,
                            "解密完成!\n输出目录: " + outputDir,
                            "成功", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception e) {
                    appendLog("[!] 错误: " + e.getMessage());
                    JOptionPane.showMessageDialog(XJarDecryptGUI.this,
                            "解密失败:\n" + e.getMessage(),
                            "错误", JOptionPane.ERROR_MESSAGE);
                }
            }
        };
        currentWorker.execute();
    }

    private void startBatchDecryption(File[] jarFiles, String outputDir, String password,
                                      DecryptMode mode, boolean skipStatic, String customAnt) {
        setUILocked(true);
        final int[] successCount = {0};
        final int[] failCount = {0};

        currentWorker = new SwingWorker<Void, String>() {
            @Override
            protected Void doInBackground() throws Exception {
                for (int i = 0; i < jarFiles.length; i++) {
                    if (isCancelled()) {
                        publish("[*] 已取消批量解密");
                        return null;
                    }
                    File f = jarFiles[i];
                    publish(String.format("[%d/%d] %s", i + 1, jarFiles.length, f.getName()));
                    publish("----------------------------------------");
                    try {
                        XJarDecryptor.decrypt(f, outputDir, password.toCharArray(), null, mode, this::publish);
                        publish("[+] 成功");
                        successCount[0]++;
                    } catch (Exception e) {
                        publish("[!] 失败: " + e.getMessage());
                        failCount[0]++;
                    }
                    publish("");
                }
                return null;
            }

            @Override
            protected void process(List<String> chunks) {
                for (String msg : chunks) appendLog(msg);
            }

            @Override
            protected void done() {
                setUILocked(false);
                appendLog("========================================");
                appendLog(String.format("[*] 批量解密完成! 成功: %d, 失败: %d, 总计: %d",
                        successCount[0], failCount[0], jarFiles.length));
                JOptionPane.showMessageDialog(XJarDecryptGUI.this,
                        String.format("批量解密完成!\n成功: %d, 失败: %d, 总计: %d\n输出目录: %s",
                                successCount[0], failCount[0], jarFiles.length, outputDir),
                        "完成", JOptionPane.INFORMATION_MESSAGE);
            }
        };
        currentWorker.execute();
    }

    private void cancelDecryption() {
        if (currentWorker != null && !currentWorker.isDone()) {
            currentWorker.cancel(true);
            appendLog("[*] 已取消解密");
        }
        setUILocked(false);
    }

    private void setUILocked(boolean locked) {
        decryptBtn.setEnabled(!locked);
        cancelBtn.setEnabled(locked);
        progressBar.setVisible(locked);
        sourceField.setEnabled(!locked);
        passwordField.setEnabled(!locked);
        outputDirField.setEnabled(!locked);
        modeComboBox.setEnabled(!locked);
        skipStaticCheckbox.setEnabled(!locked);
        useIndexFilterCheckbox.setEnabled(!locked && currentIndexInfo != null);
        antFilterField.setEnabled(!locked);
        analyzeBtn.setEnabled(!locked);
    }

    private void appendLog(String message) {
        logArea.append(message + "\n");
        logArea.setCaretPosition(logArea.getDocument().getLength());
    }

    // ---- Index Table Model ----

    private static class IndexTableModel extends AbstractTableModel {
        private static final String[] COLUMNS = {"加密条目路径", "#"};
        private List<String> data;

        public void setData(List<String> entries) {
            this.data = entries;
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return data != null ? data.size() : 0;
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int col) {
            return COLUMNS[col];
        }

        @Override
        public Object getValueAt(int row, int col) {
            if (data == null) return "";
            switch (col) {
                case 0: return data.get(row);
                case 1: return row + 1;
                default: return "";
            }
        }
    }

    // ---- Entry point ----

    public static void main(String[] args) {
        // 有命令行参数时进入 CLI 模式，否则启动 GUI
        if (args.length > 0) {
            XJarCLI.run(args);
            return;
        }

        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
        }

        SwingUtilities.invokeLater(() -> {
            XJarDecryptGUI gui = new XJarDecryptGUI();
            gui.setVisible(true);
        });
    }
}
