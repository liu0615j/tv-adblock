package com.liu.tvadblock;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.content.SharedPreferences;

/**
 * Persisted backup watchdog. The every-minute alarm in
 * {@link BootReceiver} is the fast path; this periodic job (the
 * JobScheduler minimum period, 15 minutes) survives reboots and
 * covers TVs that drop the alarm chain. Either one noticing that
 * protection is down restarts it and re-arms the other.
 */
public class WatchdogJobService extends JobService {

    private static final int JOB_ID = 7313;
    private static final int CHAIN_JOB_ID = 7314;

    @Override
    public boolean onStartJob(JobParameters params) {
        getSharedPreferences(AdBlockVpnService.PREFS, MODE_PRIVATE)
                .edit().putLong(AdBlockVpnService.KEY_LAST_TICK_AT,
                        System.currentTimeMillis()).apply();
        BootReceiver.ensureProtection(
                this, BootReceiver.ACTION_WATCHDOG, 0, true);
        // Keep the one-minute chain alive (v3.6): a system-run job
        // is another delivery path on TVs that gate broadcasts and
        // alarms behind an autostart whitelist. v3.8: force the
        // next chain link — getAllPendingJobs() includes the job
        // executing right now, so the old "schedule if not
        // pending" check saw itself, armed nothing, and the
        // chain ran exactly once.
        schedule(this, true);
        return false;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        // Ask to be rescheduled; ensureProtection already re-armed
        // the alarm watchdog if protection should be on.
        return true;
    }

    /** Schedule the backup jobs if they are not already pending. */
    public static void schedule(Context context) {
        schedule(context, false);
    }

    /**
     * forceChain=true is used by onStartJob itself: the next
     * one-minute chain link is scheduled unconditionally
     * (scheduling the same job id replaces the pending one),
     * because the currently executing chain job counts as
     * "pending" in getAllPendingJobs() and deduping against it
     * ended the chain after one run. The periodic job still
     * dedupes, or its 15-minute period would keep being pushed
     * out. Neither is scheduled when the user turned protection
     * or auto-start off.
     */
    static void schedule(Context context, boolean forceChain) {
        try {
            SharedPreferences prefs = context.getSharedPreferences(
                    AdBlockVpnService.PREFS, Context.MODE_PRIVATE);
            if (!AutoStartPolicy.watchdogShouldRearm(
                    prefs.getBoolean(AdBlockVpnService.KEY_ENABLED, false),
                    prefs.getBoolean(
                            AdBlockVpnService.KEY_AUTO_START, true))) {
                return;
            }
            JobScheduler scheduler = (JobScheduler)
                    context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (scheduler == null) return;
            boolean hasPeriodic = false;
            boolean hasChain = false;
            for (JobInfo pending : scheduler.getAllPendingJobs()) {
                if (pending.getId() == JOB_ID) hasPeriodic = true;
                if (pending.getId() == CHAIN_JOB_ID) hasChain = true;
            }
            if (AutoStartPolicy.periodicJobShouldSchedule(hasPeriodic)) {
                JobInfo job = new JobInfo.Builder(JOB_ID,
                        new ComponentName(context,
                                WatchdogJobService.class))
                        .setPeriodic(
                                AutoStartPolicy.WATCHDOG_JOB_INTERVAL_MS)
                        .setPersisted(true)
                        .build();
                scheduler.schedule(job);
            }
            if (AutoStartPolicy.chainJobShouldSchedule(
                    forceChain, hasChain)) {
                JobInfo.Builder chain = new JobInfo.Builder(
                        CHAIN_JOB_ID,
                        new ComponentName(context,
                                WatchdogJobService.class))
                        .setMinimumLatency(60 * 1000L)
                        .setOverrideDeadline(3 * 60 * 1000L)
                        .setPersisted(true);
                scheduler.schedule(chain.build());
            }
        } catch (Exception ignored) {
            // The alarm watchdog still covers the common case.
        }
    }

    public static void cancel(Context context) {
        try {
            JobScheduler scheduler = (JobScheduler)
                    context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
            if (scheduler != null) {
                scheduler.cancel(JOB_ID);
                scheduler.cancel(CHAIN_JOB_ID);
            }
        } catch (Exception ignored) {
        }
    }
}
