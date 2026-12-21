package com.liu.tvadblock;

/**
 * Pure decision logic for automatic start, kept free of Android APIs
 * so the desktop tests can cover it.
 *
 * Two separate pieces of user intent are stored:
 *  - "enabled": the user left protection on. Only a manual stop (or
 *    switching the auto-start switch off and then stopping) clears
 *    it. A tunnel failure must never clear it, otherwise one bad
 *    boot silently disables every future auto-start.
 *  - "auto_start": the 开机自动启动 switch, on by default.
 */
public final class AutoStartPolicy {

    private AutoStartPolicy() {}

    /** Broadcasts that mean "the TV just came up" on some vendor. */
    public static boolean isBootAction(String action) {
        if (action == null) return false;
        return action.equals("android.intent.action.BOOT_COMPLETED")
                || action.equals("android.intent.action.LOCKED_BOOT_COMPLETED")
                || action.equals("android.intent.action.USER_UNLOCKED")
                || action.equals("android.intent.action.QUICKBOOT_POWERON")
                || action.equals("com.htc.intent.action.QUICKBOOT_POWERON")
                || action.equals("android.intent.action.MY_PACKAGE_REPLACED");
    }

    /**
     * Whether an automatic start attempt should happen now.
     * hasVpnPermission: VpnService.prepare() returned null.
     */
    public static boolean shouldAutoStart(boolean enabledIntent,
                                          boolean autoStartSwitch,
                                          boolean hasVpnPermission,
                                          boolean alreadyRunning) {
        return enabledIntent && autoStartSwitch
                && hasVpnPermission && !alreadyRunning;
    }
}
