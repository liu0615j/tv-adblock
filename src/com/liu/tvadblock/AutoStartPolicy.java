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

    /**
     * Broadcasts that mean "the TV just came up / woke up" on some
     * vendor. A long standby wake often sends no BOOT_COMPLETED at
     * all; USER_PRESENT / POWER_CONNECTED / DREAMING_STOPPED are the
     * wake signals TVs do send, and TIME_SET fires when the clock
     * syncs shortly after boot. Every one of them is a chance to
     * notice protection is down and bring it back.
     */
    public static boolean isBootAction(String action) {
        if (action == null) return false;
        return action.equals("android.intent.action.BOOT_COMPLETED")
                || action.equals("android.intent.action.LOCKED_BOOT_COMPLETED")
                || action.equals("android.intent.action.USER_UNLOCKED")
                || action.equals("android.intent.action.QUICKBOOT_POWERON")
                || action.equals("com.htc.intent.action.QUICKBOOT_POWERON")
                || action.equals("android.intent.action.MY_PACKAGE_REPLACED")
                || action.equals("android.intent.action.USER_PRESENT")
                || action.equals("android.intent.action.ACTION_POWER_CONNECTED")
                || action.equals("android.intent.action.DREAMING_STOPPED")
                || action.equals("android.intent.action.TIME_SET");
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

    /** Self-check retries after a boot/wake start attempt. */
    public static final int MAX_RETRY_ATTEMPTS = 4;

    /**
     * Delay before retry attempt {@code attempt} (1-based), or -1
     * when retries are exhausted. The first check is soon enough to
     * catch a start that silently failed while the TV was still
     * booting; later ones back off so a TV that refuses background
     * starts is not woken forever.
     */
    public static long retryDelayMs(int attempt) {
        switch (attempt) {
            case 1: return 30 * 1000L;
            case 2: return 2 * 60 * 1000L;
            case 3: return 5 * 60 * 1000L;
            case 4: return 15 * 60 * 1000L;
            default: return -1;
        }
    }
}
