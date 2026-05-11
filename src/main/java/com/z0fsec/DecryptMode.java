package com.z0fsec;

/**
 * 解密模式枚举
 */
public enum DecryptMode {
    STANDARD("标准模式", "standard"),
    CUSTOM_ECB("自定义ECB模式", "custom"),
    AUTO("自动检测", "auto");

    private final String displayName;
    private final String commandName;

    DecryptMode(String displayName, String commandName) {
        this.displayName = displayName;
        this.commandName = commandName;
    }

    public String getDisplayName() {
        return displayName;
    }

    public String getCommandName() {
        return commandName;
    }

    @Override
    public String toString() {
        return displayName;
    }

    public static DecryptMode fromString(String text) {
        if (text == null || text.isBlank()) return AUTO;
        String lower = text.toLowerCase().trim();
        for (DecryptMode mode : values()) {
            if (mode.commandName.equals(lower) || mode.name().equals(lower)) {
                return mode;
            }
        }
        return AUTO;
    }
}
