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
                || action.equals("android.intent.action.TIME_SET")
                || action.equals("android.intent.action.TIMEZONE_CHANGED")
                || action.equals("android.intent.action.LOCALE_CHANGED");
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

    /**
     * Long-term watchdog interval. The bounded retries above only
     * cover the minutes after a boot/wake signal. A TV can also
     * clean the service up hours later, or wake from standby
     * without sending any broadcast this app can receive; without a
     * watchdog the first sign is an ad, and the user has to open
     * this app once before protection comes back. While the user
     * has left protection on, check every minute and restore it
     * silently. A manual stop or turning the auto-start switch off
     * cancels the watchdog.
     */
    public static final long WATCHDOG_INTERVAL_MS = 30 * 1000L;

    /** Backup periodic job interval (JobScheduler minimum is 15m). */
    public static final long WATCHDOG_JOB_INTERVAL_MS = 15 * 60 * 1000L;

    // ------------------------------------------------------------------
    // Guardian service (v3.7)
    //
    // Some TVs (the Xiaomi TV this was diagnosed on) expose neither
    // an autostart whitelist page nor an always-on VPN page, and
    // gate broadcasts/alarms/jobs so the watchdog tick never arrives
    // after standby; protection only came back when the user opened
    // the app. An accessibility service is bound by the system
    // itself once the user enables it once, so it is alive at boot
    // and on wake without any autostart whitelist. Ours only senses
    // "the TV woke / the window changed" — it never reads window
    // content and never records other apps.
    // ------------------------------------------------------------------

    /** Guardian connected (boot, or the user just enabled it). */
    public static final String GUARDIAN_ACTION_CONNECTED =
            "com.liu.tvadblock.GUARDIAN_CONNECTED";
    /** Guardian saw SCREEN_ON / USER_PRESENT. */
    public static final String GUARDIAN_ACTION_WAKE =
            "com.liu.tvadblock.GUARDIAN_WAKE";
    /** Guardian saw a window-state change. */
    public static final String GUARDIAN_ACTION_EVENT =
            "com.liu.tvadblock.GUARDIAN_EVENT";

    public static boolean isGuardianAction(String action) {
        return action != null
                && action.startsWith("com.liu.tvadblock.GUARDIAN");
    }

    /** Window events can fire many times a second while the user
     *  navigates; the guardian checks at most this often. */
    public static final long GUARDIAN_MIN_INTERVAL_MS = 10 * 1000L;

    /**
     * Whether a guardian event should trigger a protection check
     * now. Only when protection is down (a running tunnel needs no
     * help) and at least GUARDIAN_MIN_INTERVAL_MS since the last
     * check. lastCheckMs <= 0 means "never checked". A clock that
     * went backwards (elapsedRealtime resets at reboot, but the
     * guardian instance is recreated then too) counts as due.
     */
    public static boolean guardianShouldCheck(long nowMs,
                                              long lastCheckMs,
                                              boolean alreadyRunning) {
        if (alreadyRunning) return false;
        if (lastCheckMs <= 0) return true;
        if (nowMs < lastCheckMs) return true;
        return nowMs - lastCheckMs >= GUARDIAN_MIN_INTERVAL_MS;
    }

    /**
     * Whether our guardian service appears in the system's
     * enabled-accessibility-services setting
     * (Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES): a
     * colon-separated list of flattened component names, each either
     * "package/full.ClassName" or the short "package/.ClassName".
     * Pure string logic so the desktop tests can cover it; only our
     * own service is ever looked for.
     */
    public static boolean isGuardianListed(String enabledServices,
                                           String packageName,
                                           String className) {
        return isComponentListed(enabledServices, packageName, className);
    }

    /**
     * Whether one of our own services appears in a colon-separated
     * system setting of flattened component names
     * ("package/full.ClassName" or short "package/.ClassName").
     * Used for both the accessibility guardian setting and the
     * notification-listener setting; only our own service is ever
     * looked for.
     */
    public static boolean isComponentListed(String enabledServices,
                                            String packageName,
                                            String className) {
        if (enabledServices == null || packageName == null
                || className == null) {
            return false;
        }
        String full = packageName + "/" + className;
        String shortForm = className.startsWith(packageName)
                ? packageName + "/"
                        + className.substring(packageName.length())
                : null;
        for (String entry : enabledServices.split(":")) {
            String e = entry.trim();
            if (e.equals(full)) return true;
            if (shortForm != null && e.equals(shortForm)) return true;
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Revival listener (v3.8)
    //
    // Root cause found on the Xiaomi TV: standby firmware
    // force-stops non-whitelisted third-party apps
    // (killAllThirdApp). One force-stop cancels the watchdog
    // alarm, the jobs and broadcast delivery, and switches the
    // accessibility guardian off — every v3.4-v3.7 layer died the
    // same way, and protection only came back when the user
    // opened the app. A notification listener is different:
    // notification access survives a force-stop and the system
    // rebinds the listener by itself, so onListenerConnected is
    // a wake-up call the firmware cannot take away. Ours never
    // reads notification content; a posted notification is only
    // a throttled "the TV is awake" cue, exactly like a guardian
    // window event.
    // ------------------------------------------------------------------

    /** Revival listener connected (boot/wake rebind, or the user
     *  just enabled 开机复活). */
    public static final String REVIVAL_ACTION_CONNECTED =
            "com.liu.tvadblock.REVIVAL_CONNECTED";
    /** A notification was posted somewhere on the TV; only the
     *  fact, never the content, is used as an awake cue. */
    public static final String REVIVAL_ACTION_NOTIFICATION =
            "com.liu.tvadblock.REVIVAL_NOTIFICATION";
    /** The sync framework ran the revival sync adapter (v3.9):
     *  a settings write (including the standby force-stop
     *  dropping the guardian) or the 15-minute periodic sync.
     *  This is the layer that needs no settings page, for TVs
     *  like Xiaomi's that hide the notification-access UI. */
    public static final String REVIVAL_ACTION_SYNC =
            "com.liu.tvadblock.REVIVAL_SYNC";

    public static boolean isRevivalAction(String action) {
        return action != null
                && action.startsWith("com.liu.tvadblock.REVIVAL");
    }

    public static boolean isSyncRevivalAction(String action) {
        return REVIVAL_ACTION_SYNC.equals(action);
    }

    /** Notifications can arrive in bursts; a posted-notification
     *  cue checks at most this often. The connected callback is
     *  not throttled: it is the actual wake-up signal. */
    public static final long REVIVAL_MIN_INTERVAL_MS = 30 * 1000L;

    /**
     * Whether a posted-notification cue should trigger a
     * protection check now. Same shape as guardianShouldCheck,
     * with the longer revival interval. lastCheckMs <= 0 means
     * "never checked"; a backwards clock counts as due.
     */
    public static boolean revivalShouldCheck(long nowMs,
                                             long lastCheckMs,
                                             boolean alreadyRunning) {
        if (alreadyRunning) return false;
        if (lastCheckMs <= 0) return true;
        if (nowMs < lastCheckMs) return true;
        return nowMs - lastCheckMs >= REVIVAL_MIN_INTERVAL_MS;
    }

    /**
     * Whether our revival listener appears in the system's
     * enabled_notification_listeners setting, for the
     * 开机复活：已开/未开 status line.
     */
    public static boolean isRevivalListed(String enabledListeners,
                                          String packageName,
                                          String className) {
        return isComponentListed(enabledListeners, packageName, className);
    }

    // ------------------------------------------------------------------
    // Watchdog chain decisions (v3.8)
    // ------------------------------------------------------------------

    /** Whether the watchdog should be (re)armed at all: only while
     *  the user left protection on and the auto-start switch on.
     *  Every re-arm site (tick, service start, boot broadcast,
     *  opening the app, guardian/revival check) goes through this
     *  so one swallowed alarm delivery cannot end the chain. */
    public static boolean watchdogShouldRearm(boolean enabledIntent,
                                              boolean autoStartSwitch) {
        return enabledIntent && autoStartSwitch;
    }

    /** The 15-minute periodic backup job: schedule only when it is
     *  not already pending. Rescheduling it every tick would keep
     *  pushing its period out and it would never run. */
    public static boolean periodicJobShouldSchedule(
            boolean alreadyPending) {
        return !alreadyPending;
    }

    /**
     * The one-minute chain job. getAllPendingJobs() includes the
     * job that is currently executing, so "schedule if not
     * pending" made the chain run exactly once: while the chain
     * job itself was running it looked pending and no next link
     * was ever armed. When the chain job itself finishes
     * (forceNext), the next link is scheduled unconditionally —
     * scheduling the same job id replaces whatever is pending.
     * External callers still dedupe.
     */
    public static boolean chainJobShouldSchedule(boolean forceNext,
                                                 boolean alreadyPending) {
        return forceNext || !alreadyPending;
    }

    /**
     * Whether the tunnel behind the running flag is actually
     * alive. The static running flag can outlive the tunnel
     * (reader thread died, TUN fd closed by the system, engine
     * stopped); trusting the flag alone left a zombie that every
     * check reported as "正在拦截" while ads passed. All parts
     * must be present: flag set, TUN fd valid, reader thread
     * alive, and — in full-tunnel mode — the forwarding engine
     * running. DNS modes have no engine (engineExpected=false).
     */
    public static boolean tunnelLooksAlive(boolean runningFlag,
                                           boolean tunFdValid,
                                           boolean readerAlive,
                                           boolean engineExpected,
                                           boolean engineAlive) {
        if (!runningFlag) return false;
        if (!tunFdValid) return false;
        if (!readerAlive) return false;
        return !engineExpected || engineAlive;
    }

    /**
     * Whether a watchdog/revival/guardian/open-app check should
     * (re)start protection: the user left it on, and either it
     * is not running or the running flag is a zombie over a dead
     * tunnel. A manual stop or auto-start switch off never
     * restores.
     */
    public static boolean checkShouldRestore(boolean enabledIntent,
                                             boolean autoStartSwitch,
                                             boolean runningFlag,
                                             boolean tunnelAlive) {
        if (!watchdogShouldRearm(enabledIntent, autoStartSwitch)) {
            return false;
        }
        return !runningFlag || !tunnelAlive;
    }
}
