package com.liu.tvadblock;

import android.accounts.AbstractAccountAuthenticator;
import android.accounts.Account;
import android.accounts.AccountAuthenticatorResponse;
import android.accounts.AccountManager;
import android.accounts.NetworkErrorException;
import android.app.Service;
import android.content.AbstractThreadedSyncAdapter;
import android.content.ContentProviderClient;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.SyncResult;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.UserManager;

/**
 * Sync-framework revival (v3.9) — the no-settings-page fix for
 * Xiaomi TVs.
 *
 * Why this layer exists: the v3.8 revival listener works only
 * once notification access is granted, but Xiaomi TV firmware
 * hides the notification-access settings UI entirely. On the
 * diagnosed TV, tapping ①开启开机复活 resolved to a settings
 * activity that finished immediately and dropped the user back
 * on the main screen, so the grant could never be given from
 * the TV itself (only over ADB, which ordinary users will not
 * do). The accessibility guardian has the same hidden-page
 * problem, and a standby force-stop switches it off anyway.
 *
 * The sync framework has no such gate. The app registers its
 * own account and a sync adapter on the "settings" authority
 * with supportsUploading=true. SettingsProvider reports every
 * settings write as a network-sync change, so SyncManager runs
 * a local sync shortly after any setting changes — and the
 * firmware's standby kill is itself such a write (Android
 * drops the guardian from enabled_accessibility_services, and
 * wake-up toggles other settings). The sync jobs belong to the
 * system, so a force-stop leaves them in place and SyncManager
 * still binds this service in a force-stopped app. A 15-minute
 * periodic sync is armed as a second trigger for long standby.
 * Nothing is synced anywhere: the callback only checks whether
 * protection is down and restores it, through the same
 * BootReceiver.ensureProtection every other layer uses.
 *
 * The account cannot sign in to anything (the authenticator
 * returns null for every operation) and no data leaves the TV.
 * A manual stop or switching 开机自动启动 off means the sync
 * callback stays silent, exactly like the other layers.
 */
public final class RevivalSync {

    private static final String AUTHORITY = "settings";
    private static final String ACCOUNT_NAME = "电视去广告";
    /** Periodic backup trigger, seconds. SyncManager treats this
     *  as a floor and batches it; the settings-write trigger is
     *  the fast path. */
    static final long PERIODIC_SYNC_SECONDS = 15 * 60L;

    private RevivalSync() {
    }

    /**
     * Make sure the account exists and the sync adapter is
     * armed. Safe to call on every app open / protection start;
     * every step is idempotent. Returns whether the layer is
     * ready afterwards.
     */
    public static boolean ensure(Context context) {
        try {
            if (!userUnlocked(context)) return false;
            Account account = account(context, true);
            if (account == null) return false;
            if (ContentResolver.getIsSyncable(account, AUTHORITY) <= 0) {
                ContentResolver.setIsSyncable(account, AUTHORITY, 1);
            }
            if (!ContentResolver.getSyncAutomatically(
                    account, AUTHORITY)) {
                ContentResolver.setSyncAutomatically(
                        account, AUTHORITY, true);
            }
            ContentResolver.addPeriodicSync(account, AUTHORITY,
                    Bundle.EMPTY, PERIODIC_SYNC_SECONDS);
            return isReady(context);
        } catch (Exception e) {
            return false;
        }
    }

    /** Whether the sync revival layer is armed, for the
     *  同步复活：已备好/未备好 status line. Master auto-sync off
     *  counts as not ready: SyncManager will not run us. */
    public static boolean isReady(Context context) {
        try {
            Account account = account(context, false);
            return account != null
                    && ContentResolver.getIsSyncable(
                            account, AUTHORITY) > 0
                    && ContentResolver.getSyncAutomatically(
                            account, AUTHORITY)
                    && ContentResolver.getMasterSyncAutomatically();
        } catch (Exception e) {
            return false;
        }
    }

    private static Account account(Context context, boolean create) {
        AccountManager accounts = AccountManager.get(context);
        String type = context.getPackageName();
        Account[] existing = accounts.getAccountsByType(type);
        if (existing != null && existing.length > 0) {
            return existing[0];
        }
        if (!create) return null;
        Account account = new Account(ACCOUNT_NAME, type);
        return accounts.addAccountExplicitly(account, null, null)
                ? account : null;
    }

    private static boolean userUnlocked(Context context) {
        if (Build.VERSION.SDK_INT < 24) return true;
        try {
            UserManager users = (UserManager) context
                    .getSystemService(Context.USER_SERVICE);
            return users == null || users.isUserUnlocked();
        } catch (Exception e) {
            return true;
        }
    }

    /** Bound by SyncManager when a sync runs. */
    public static class RevivalSyncService extends Service {
        private Adapter adapter;

        @Override
        public void onCreate() {
            super.onCreate();
            adapter = new Adapter(getApplicationContext());
        }

        @Override
        public IBinder onBind(Intent intent) {
            return adapter.getSyncAdapterBinder();
        }
    }

    private static class Adapter extends AbstractThreadedSyncAdapter {
        Adapter(Context context) {
            super(context, false);
        }

        @Override
        public void onPerformSync(Account account, Bundle extras,
                                  String authority,
                                  ContentProviderClient provider,
                                  SyncResult syncResult) {
            Context context = getContext();
            if (!userUnlocked(context)) return;
            SharedPreferences prefs = context.getSharedPreferences(
                    AdBlockVpnService.PREFS, Context.MODE_PRIVATE);
            boolean enabled = prefs.getBoolean(
                    AdBlockVpnService.KEY_ENABLED, false);
            boolean autoStart = prefs.getBoolean(
                    AdBlockVpnService.KEY_AUTO_START, true);
            if (!AutoStartPolicy.watchdogShouldRearm(
                    enabled, autoStart)) {
                // Manually stopped or auto-start off: stay silent.
                return;
            }
            prefs.edit().putLong(
                    AdBlockVpnService.KEY_LAST_TICK_AT,
                    System.currentTimeMillis()).apply();
            if (AdBlockVpnService.running
                    && AdBlockVpnService.tunnelAlive()) {
                BootReceiver.scheduleWatchdog(context);
                return;
            }
            BootReceiver.ensureProtection(context,
                    AutoStartPolicy.REVIVAL_ACTION_SYNC, 0, false);
        }
    }

    /** The account type the sync adapter runs under. It cannot
     *  sign in to anything; every operation returns null. */
    public static class RevivalAccountService extends Service {
        private Authenticator authenticator;

        @Override
        public void onCreate() {
            super.onCreate();
            authenticator = new Authenticator(this);
        }

        @Override
        public IBinder onBind(Intent intent) {
            return authenticator.getIBinder();
        }
    }

    private static class Authenticator
            extends AbstractAccountAuthenticator {
        Authenticator(Context context) {
            super(context);
        }

        @Override
        public Bundle editProperties(
                AccountAuthenticatorResponse response,
                String accountType) {
            return null;
        }

        @Override
        public Bundle addAccount(
                AccountAuthenticatorResponse response,
                String accountType, String authTokenType,
                String[] requiredFeatures, Bundle options) {
            return null;
        }

        @Override
        public Bundle confirmCredentials(
                AccountAuthenticatorResponse response,
                Account account, Bundle options)
                throws NetworkErrorException {
            return null;
        }

        @Override
        public Bundle getAuthToken(
                AccountAuthenticatorResponse response,
                Account account, String authTokenType,
                Bundle options) throws NetworkErrorException {
            return null;
        }

        @Override
        public String getAuthTokenLabel(String authTokenType) {
            return null;
        }

        @Override
        public Bundle updateCredentials(
                AccountAuthenticatorResponse response,
                Account account, String authTokenType,
                Bundle options) throws NetworkErrorException {
            return null;
        }

        @Override
        public Bundle hasFeatures(
                AccountAuthenticatorResponse response,
                Account account, String[] features)
                throws NetworkErrorException {
            Bundle result = new Bundle();
            result.putBoolean(AccountManager.KEY_BOOLEAN_RESULT, false);
            return result;
        }
    }
}
