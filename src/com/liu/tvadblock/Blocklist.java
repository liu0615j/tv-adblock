package com.liu.tvadblock;

import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Self-maintained ad / tracking domain lists for TV use.
 *
 * Domains were collected from public ad-blocking rule references and
 * platform ad-SDK documentation (see README.md in this folder for the
 * source list). No third-party list file is embedded verbatim.
 *
 * Matching: suffix match (an entry also covers its sub-domains).
 * When both a whitelist entry and a block entry match, the LONGER
 * (more specific) entry wins, so e.g. "cm.bilibili.com" is blocked
 * while the rest of "bilibili.com" stays reachable, and a specific
 * whitelisted host can rescue a broader blocked suffix.
 *
 * Three modes:
 *  - SMART ("智能拦截", default): STANDARD list plus heuristic
 *    scoring that recognises ad-like hosts not on any list yet
 *    (ad.*, *.tracker.*, ssp/dsp labels, ad-tech names, ...), plus
 *    addresses the app learned on this TV from the user's
 *    "刚才有广告" / "视频打不开" feedback.
 *  - STANDARD: verified ad-delivery / ad-SDK / tracking hosts only.
 *  - STRONG ("普通（会漏广告）", renamed v3.8 from 强力全面 so it cannot be confused with 全拦强力): STANDARD plus lower-confidence hosts and
 *    a lower heuristic threshold. Strong mode may make some players
 *    sit on a black screen counting down; the UI tells the user to
 *    fall back to SMART or STANDARD then.
 *
 * Heuristics never override protected hosts (login, payment, DRM,
 * exact whitelisted player hosts) and only block video-CDN hosts
 * when a label unambiguously names an ad service.
 */
public final class Blocklist {

    public static final int MODE_STANDARD = 0;
    public static final int MODE_STRONG = 1;
    public static final int MODE_SMART = 2;
    /**
     * "全拦强力" (v3.0): full-tunnel mode. Domain matching is the
     * same as STRONG (strong list + low heuristic threshold); the
     * difference is where it is applied — to the SNI/Host of the
     * actual TCP connection, not only to DNS queries.
     */
    public static final int MODE_FULL = 3;

    /**
     * v3.10: only 全拦强力 and 智能拦截 remain selectable. The old
     * 普通（强力全面）and 标准 modes leaked ads and were easy to
     * switch into by mistake, so a saved old mode (or any unknown
     * value) falls back to 全拦强力 instead of staying weak.
     */
    public static int normalizeMode(int mode) {
        return mode == MODE_SMART ? MODE_SMART : MODE_FULL;
    }

    private Blocklist() {}

    // ------------------------------------------------------------------
    // Whitelist: main sites, login, payment and video CDNs that must
    // keep working. Specific block entries below still win over these
    // broader suffixes because the longer match wins.
    // ------------------------------------------------------------------
    private static final String[] WHITELIST = {
        // Tencent Video main / playback
        "v.qq.com", "video.qq.com", "gtimg.com", "qpic.cn", "tenpay.com",
        // iQiyi / GITV main, images, login
        "iqiyi.com", "qiyi.com", "iqiyipic.com", "gitv.tv", "ppsimg.com",
        "passport.iqiyi.com",
        // Youku main, API, login, DRM, video CDN (cibntv carries the
        // actual stream; alikunlun/alibabadns are Alibaba HTTPDNS used
        // by the player and must not be blocked)
        "youku.com", "v.youku.com", "acs.youku.com", "un-acs.youku.com",
        "cnpassport.youku.com", "drm-license.youku.com", "cibntv.net",
        "ykimg.com", "alicdn.com", "alikunlun.com", "alibabadns.com",
        "cdngslb.com", "tbcache.com", "soku.com",
        // Mango TV main; tb.mgtv.com serves a player SDK script that
        // some players need, so it is explicitly rescued.
        "mgtv.com", "hunantv.com", "tb.mgtv.com",
        // Bilibili main + image/video CDN
        "bilibili.com", "hdslb.com", "biliapi.net", "bilivideo.com",
        // Payment / account endpoints
        "auth.alipay.com", "mclient.alipay.com", "wx.tenpay.com",
        // Xiaomi account / app store basics (ad hosts below are more
        // specific and still blocked)
        "account.xiaomi.com", "api.account.xiaomi.com",
    };

    // ------------------------------------------------------------------
    // STANDARD block list, grouped by category.
    // ------------------------------------------------------------------
    private static final String[] TV_SYSTEM = {
        // Xiaomi / Redmi TV system ads & telemetry
        "ad.mi.com", "ad.xiaomi.com", "ad1.xiaomi.com",
        "api.ad.xiaomi.com", "sdkconfig.ad.xiaomi.com",
        "new.api.ad.xiaomi.com", "cdn.ad.xiaomi.com", "e.ad.xiaomi.com",
        "ssp.ad.xiaomi.com", "adv.sec.miui.com", "mitv.tracking.miui.com",
        "data.mistat.xiaomi.com", "mistat.xiaomi.com", "tracking.mi.com",
        "o2o.api.xiaomi.com", "gallery.pandora.xiaomi.com",
        "mishop.pandora.xiaomi.com", "de.pandora.xiaomi.com",
        "stat.pandora.xiaomi.com", "upgrade.mishop.pandora.xiaomi.com",
        "bss.pandora.xiaomi.com", "dvb.pandora.xiaomi.com",
        "jellyfish.pandora.xiaomi.com", "starfish.pandora.xiaomi.com",
        "tat.pandora.xiaomi.com", "video.market.xiaomi.com",
        "tracking.miui.com", "adx.v.mitvos.com",
        // Kuyun (Xiaomi TV viewing-data / ad measurement)
        "config.kuyun.com", "logonext.tv.kuyun.com", "tvapi.kuyun.com",
        "alert.kuyun.com",
        // Hpplay (cast receiver ads seen on Xiaomi TV)
        "ad.hpplay.cn", "adc.hpplay.cn", "adcdn.hpplay.cn",
        "adeng.hpplay.cn", "sdkauth.hpplay.cn", "api.hpplay.com.cn",
        // Aiseet / Atianqi (TV launcher ad & weather-push hosts)
        "gvod.aiseejapp.atianqi.com", "tv.aiseet.atianqi.com",
        "omgmta.play.aiseet.atianqi.com", "vv.play.aiseet.atianqi.com",
        // Hisense VIDAA ad / telemetry hosts (publicly documented)
        "rsc-ads.vidaahub.com", "rsc-mntz.vidaahub.com",
        "ter-jrnl-eu.vidaahub.com", "exc-jrnl-eu.vidaahub.com",
    };

    private static final String[] TENCENT_VIDEO = {
        // 广点通 / 优量汇 (Tencent ad platform + SDK)
        "gdt.qq.com", "sdk.e.qq.com", "api.e.qq.com",
        "tangram.e.qq.com", "adsmind.gdtimg.com", "adsmind.ugdtimg.com",
        "pgdt.gtimg.cn", "pgdt.ugdtimg.com", "qzs.gdtimg.com",
        "qzs.qq.com",
        // Tencent Video ad delivery / measurement
        "l.qq.com", "ad.qq.com", "ads.qq.com", "res.ab.qq.com",
        "news.ssp.qq.com", "ssp.qq.com", "iwan-s.video.qq.com",
        "sdkconfig.video.qq.com", "info4.video.qq.com",
        "info6.video.qq.com", "beacon.qq.com", "snowflake.qq.com",
        "pingma.qq.com", "pingjs.qq.com", "tajs.qq.com",
        "pingtcss.qq.com", "tdid.m.qq.com",
        "wxsnsad.tc.qq.com", "wxsnsdy.tc.qq.com",
        "ad.tencentmusic.com", "tmead.y.qq.com",
    };

    private static final String[] IQIYI = {
        // Cupid is iQiyi's ad-delivery system (incl. GITV/奇异果 TV)
        "cupid.iqiyi.com", "cupid.qiyi.com", "cupid.ptqy.gitv.tv",
        "afp.iqiyi.com", "afp.qiyi.com", "ad.m.iqiyi.com",
        "c.uaa.iqiyi.com", "mbdlog.iqiyi.com", "ifacelog.iqiyi.com",
        "policy.video.iqiyi.com", "msg.video.qiyi.com",
        "msg2.video.qiyi.com", "cr-status.iqiyi.com",
        "paopao-monitor.iqiyi.com", "puma-api.iqiyi.com",
        "apisgame.iqiyi.com", "static.g.iqiyi.com", "show.ssports.com",
        "cloudpush.iqiyi.com", "rcd.iqiyi.com", "ckm.iqiyi.com",
        "afdback.ppsimg.com", "adtrack.enlightent.cn",
        "msg.iqiyi.com", "notice.iqiyi.com", "static-s.iqiyi.com",
        "ad.video.iqiyi.com", "msg.video.ptqy.gitv.tv",
        "msg2.video.ptqy.gitv.tv", "puma-api.ptqy.gitv.tv",
        // Seen on tai's TV 2026-12-26 leaking past v3.3
        "net-cross.ptqy.gitv.tv", "gstat.ptmi.gitv.tv",
        // HTTPDNS / DoH side channels: blocking these forces the app
        // back to system DNS, where the ad hosts above can be seen
        // and blocked instead of being resolved out of sight.
        "dns.iqiyi.com", "dns.qiyipic.iqiyi.com", "doh.iqiyi.com",
        "doh.ptqy.gitv.tv",
    };

    private static final String[] YOUKU = {
        "atm.youku.com", "cad.youku.com", "ad.api.3g.youku.com",
        "yk-ssp.ad.youku.com", "ykad-data.youku.com", "ems.youku.com",
        "api.appsdk.soku.com",
        // Alibaba ad / measurement used by Youku & 酷喵
        "mmstat.com", "tanx.com", "atanx.alicdn.com",
    };

    private static final String[] MANGO = {
        // da.* is Mango TV's ad-delivery sub-domain
        "da.mgtv.com", "da.hunantv.com", "ad-survey.com",
        "miaozhen.com",
    };

    private static final String[] BILIBILI = {
        "cm.bilibili.com", "tracker.biliapi.net",
    };

    private static final String[] AD_SDKS = {
        // ByteDance 穿山甲 (Pangle) ad SDK
        "pangolin-sdk-toutiao.com", "pangolin-sdk-toutiao-b.com",
        "pangolin-sdk-toutiao1.com", "pglstatp-toutiao.com",
        "pangolin-dsp-toutiao.com", "is.snssdk.com",
        // Kuaishou ad SDK
        "open.e.kuaishou.com", "open.e.kuaishou.cn", "e.kuaishou.com",
        "api.e.kuaishou.com", "adkwai.com", "adukwai.com",
        "kuaishouzt.com",
        // Baidu ad union / 百青藤
        "mobads.baidu.com", "cpro.baidu.com", "pos.baidu.com",
        "cbjs.baidu.com", "nadvideo.baidu.com", "nadvideo2.baidu.com",
        "afd.baidu.com", "als.baidu.com", "eclick.baidu.com",
        "hm.baidu.com", "ad.baidu.com",
        // Other domestic SDKs / measurement
        "dc.sigmob.cn", "sigmob.cn", "anythinktech.com", "yfanads.com",
        "alog.umeng.com", "umtrack.com", "talkingdata.com",
        "talkingdata.net", "admaster.com.cn", "cnzz.com", "mediav.com",
        "getui.com", "igexin.com", "jpush.cn",
        "ad.sina.com.cn", "ads.sina.com.cn", "ad.360.cn", "ads.360.cn",
        "ad.uc.cn", "ads.uc.cn",
        // Google ads / analytics
        "doubleclick.net", "doubleclick-cn.net", "googlesyndication.com",
        "googleadservices.com", "adservice.google.com",
        "google-analytics.com", "googletagmanager.com",
        "googletagservices.com", "admob.com", "imasdk.googleapis.com",
        "ads.youtube.com",
        // Global ad networks / attribution
        "amazon-adsystem.com", "adnxs.com", "criteo.com", "criteo.net",
        "pubmatic.com", "rubiconproject.com", "moatads.com",
        "scorecardresearch.com", "quantserve.com", "outbrain.com",
        "taboola.com", "unityads.unity3d.com", "applovin.com",
        "vungle.com", "chartboost.com", "inmobi.com", "flurry.com",
        "adjust.com", "appsflyer.com",
        // More domestic ad platforms seen inside TV apps
        "oceanengine.com", "alimama.com", "union.jd.com",
        "kepler.jd.com", "g.163.com", "nex.163.com",
    };

    // Private encrypted DNS (DoH/DoT/HTTPDNS) endpoints. Blocking
    // these forces apps back to the system resolver, where ad hosts
    // can be seen and filtered instead of resolved out of sight.
    private static final String[] PRIVATE_DNS = {
        "dns.google", "cloudflare-dns.com", "dns.quad9.net",
        "doh.opendns.com", "dns.adguard-dns.com", "dns.nextdns.io",
        "doh.dns.sb", "dns.alidns.com", "doh.pub", "dot.pub",
        "doh.360.cn", "dns.360.cn", "httpdns.360.cn",
        "dns.twnic.tw", "doh.twnic.tw",
    };

    // ------------------------------------------------------------------
    // STRONG-only extras: lower confidence or broader. These can make
    // a player wait on a black screen, so they stay out of STANDARD.
    // ------------------------------------------------------------------
    private static final String[] STRONG_EXTRA = {
        // Xiaomi broader system / store / push hosts
        "appstore.pandora.xiaomi.com", "appstore.cdn.pandora.xiaomi.com",
        "pandora.mi.com", "api.io.mi.com", "tvmanager.pandora.xiaomi.com",
        "tv.weixin.pandora.xiaomi.com", "file.xmpush.xiaomi.com",
        "broker.mqtt.pandora.xiaomi.com", "stats.xiaomi.com",
        // Tencent broader telemetry / push / stats
        "mdevstat.qqlive.qq.com", "bugly.qq.com", "tpns.qq.com",
        "ios.video.mpush.qq.com", "rmonitor.qq.com", "report.qq.com",
        "otheve.beacon.qq.com",
        // iQiyi / Youku / Bilibili broader tracking
        "gamecenter.iqiyi.com", "hotchat-im.iqiyi.com",
        "hudong.alicdn.com", "data.bilibili.com",
        // ByteDance / Kuaishou broader SDK families
        "snssdk.com", "snssdk.cn", "pstatp.com",
        // Push / analytics / crash SDKs
        "jiguang.cn", "umeng.com", "umengcloud.com",
        "app-measurement.com", "branch.io",
        // Generic domestic ad hosts seen in public rules
        "adservice.sohu.com", "pv.sohu.com", "ad.letv.com",
        "ads.letv.com", "adservice.letv.com",
    };

    private static final Set<String> WHITE_SET = toSet(WHITELIST);
    private static final Set<String> STANDARD_SET = buildStandard();
    private static final Set<String> STRONG_SET = buildStrong();

    private static Set<String> toSet(String[] arr) {
        Set<String> s = new HashSet<>();
        for (String d : arr) s.add(d);
        return s;
    }

    private static Set<String> buildStandard() {
        Set<String> s = new HashSet<>();
        for (String[] group : new String[][]{
                TV_SYSTEM, TENCENT_VIDEO, IQIYI, YOUKU, MANGO, BILIBILI,
                AD_SDKS, PRIVATE_DNS}) {
            for (String d : group) s.add(d);
        }
        return s;
    }

    private static Set<String> buildStrong() {
        Set<String> s = new HashSet<>(STANDARD_SET);
        for (String d : STRONG_EXTRA) s.add(d);
        return s;
    }

    public static int standardCount() { return STANDARD_SET.size(); }
    public static int strongCount() { return STRONG_SET.size(); }
    public static int whitelistCount() { return WHITE_SET.size(); }

    public static int tvSystemCount() { return TV_SYSTEM.length; }
    public static int tencentCount() { return TENCENT_VIDEO.length; }
    public static int iqiyiCount() { return IQIYI.length; }
    public static int youkuCount() { return YOUKU.length; }
    public static int mangoCount() { return MANGO.length; }
    public static int bilibiliCount() { return BILIBILI.length; }
    public static int sdkCount() { return AD_SDKS.length; }
    public static int privateDnsCount() { return PRIVATE_DNS.length; }
    public static int strongExtraCount() { return STRONG_EXTRA.length; }

    /** Normalize: trim, lower-case, strip trailing dot(s). */
    public static String normalize(String domain) {
        if (domain == null) return "";
        String d = domain.trim().toLowerCase(Locale.ROOT);
        while (d.endsWith(".")) d = d.substring(0, d.length() - 1);
        while (d.startsWith(".")) d = d.substring(1);
        return d;
    }

    /** Length of the longest suffix entry in {@code set} matching d, or -1. */
    private static int longestMatch(Set<String> set, String d) {
        String cur = d;
        while (true) {
            if (set.contains(cur)) return cur.length();
            int dot = cur.indexOf('.');
            if (dot < 0) return -1;
            cur = cur.substring(dot + 1);
            if (cur.isEmpty()) return -1;
        }
    }

    // ------------------------------------------------------------------
    // Smart heuristics
    // ------------------------------------------------------------------

    // Hosts heuristics must never block: login, payment, DRM and exact
    // player hosts that are known to be required.
    private static final String[] PROTECTED = {
        "passport.iqiyi.com", "cnpassport.youku.com",
        "drm-license.youku.com", "tenpay.com", "auth.alipay.com",
        "mclient.alipay.com", "account.xiaomi.com",
        "api.account.xiaomi.com", "tb.mgtv.com",
    };

    // Video / image CDN suffixes: only an unambiguous ad label
    // (score 100) may block a host under these, so a stats- or
    // log-named CDN node can never break playback.
    private static final String[] CDN_SUFFIXES = {
        "gtimg.com", "qpic.cn", "iqiyipic.com", "ppsimg.com",
        "cibntv.net", "ykimg.com", "alicdn.com", "alikunlun.com",
        "alibabadns.com", "cdngslb.com", "tbcache.com", "hdslb.com",
        "bilivideo.com",
    };

    private static boolean suffixIn(String[] arr, String d) {
        for (String suffix : arr) {
            if (d.equals(suffix) || d.endsWith("." + suffix)) return true;
        }
        return false;
    }

    private static boolean hasProtectedLabel(String d) {
        for (String label : d.split("\\.")) {
            switch (label) {
                case "passport": case "login": case "auth":
                case "pay": case "payment": case "drm":
                case "license":
                    return true;
                default:
                    break;
            }
        }
        return false;
    }

    /**
     * How ad-like a host name looks, 0..100, from its labels alone.
     * 100 = a label unambiguously names an ad service (ad, ads, ssp,
     * dsp, pangolin, ...). 70-90 = strong ad/tracking signal.
     * 55-69 = weak signal (stat/log/report style hosts), only used
     * by STRONG mode and by on-device learning candidates.
     */
    public static int suspicionScore(String domain) {
        String d = normalize(domain);
        if (d.isEmpty() || !d.contains(".")) return 0;
        int best = 0;
        for (String label : d.split("\\.")) {
            int score = labelScore(label);
            if (score > best) best = score;
            if (best >= 100) return 100;
        }
        return best;
    }

    private static int labelScore(String label) {
        switch (label) {
            case "ad": case "ads": case "adservice": case "adservices":
            case "adserver": case "adsdk": case "adapi": case "adx":
            case "adnet": case "adunion": case "advert":
            case "advertising": case "adtrack": case "adtracking":
            case "adcdn": case "adimg": case "adimage": case "adcontent":
            case "adpush": case "adstat": case "adlog": case "admonitor":
            case "adreport": case "adcollect": case "adconfig":
            case "openad": case "splashad": case "interstitial":
            case "rewardad": case "nativead": case "bannerad":
            case "pangolin": case "ssp": case "dsp":
            case "sponsor": case "sponsored":
                return 100;
            case "gdt": case "cupid": case "tanx": case "mobads":
            case "admaster": case "adkwai": case "adukwai":
            case "doubleclick": case "admob":
            // Private DNS side channels bypass this filter entirely;
            // failing them sends the app back to system DNS.
            case "httpdns": case "httpsdns": case "doh":
                return 90;
            case "tracker": case "tracking": case "telemetry":
            case "analytics": case "beacon": case "promo":
            case "promotion": case "marketing": case "campaign":
                return 70;
            case "stat": case "stats": case "statistics":
            case "log": case "logs": case "report": case "monitor":
            case "measurement": case "collect": case "collector":
                return 55;
            default:
                break;
        }
        if (label.contains("pangolin") || label.contains("advert")) {
            return 90;
        }
        if (label.startsWith("ad-") || label.endsWith("-ad")
                || label.startsWith("ads-") || label.endsWith("-ads")
                || label.contains("-ad-") || label.contains("-ads-")) {
            return 85;
        }
        // ad1, ads12, ads12-normal-... (ByteDance style)
        if ((label.startsWith("ad") || label.startsWith("ads"))
                && label.length() > 2
                && Character.isDigit(label.charAt(2))) {
            return 85;
        }
        if (label.startsWith("ads") && label.contains("-normal")) {
            return 85;
        }
        // googleads / mobads style, but not downloads/uploads/leads
        if (label.endsWith("ads") && label.length() > 5
                && !label.equals("downloads") && !label.equals("uploads")) {
            return 80;
        }
        for (String token : label.split("[-_]")) {
            if (token.equals("ad") || token.equals("ads")) return 85;
            if (token.equals("sponsor") || token.equals("promo")) return 70;
            if (token.equals("track") || token.equals("tracker")) return 70;
        }
        return 0;
    }

    /** True when heuristics must leave this host alone. */
    private static boolean heuristicProtected(String d, int score) {
        if (suffixIn(PROTECTED, d)) return true;
        if (hasProtectedLabel(d) && score < 100) return true;
        if (suffixIn(CDN_SUFFIXES, d) && score < 100) return true;
        return false;
    }

    /**
     * A host worth learning when the user reports "刚才有广告":
     * ad-like enough to be a plausible culprit, never a protected
     * login/payment/DRM/CDN host.
     */
    public static boolean isLearnCandidate(String domain) {
        String d = normalize(domain);
        if (d.isEmpty() || !d.contains(".")) return false;
        int score = suspicionScore(d);
        if (score < 55) return false;
        if (heuristicProtected(d, score)) return false;
        // Exact whitelisted main hosts are never learned away.
        if (WHITE_SET.contains(d)) return false;
        return true;
    }

    public static boolean isBlocked(String domain, int mode) {
        return isBlocked(domain, mode, null, null);
    }

    /**
     * @param learnedBlock hosts learned on this TV from ad reports
     * @param learnedAllow hosts the user rescued after black screens;
     *                     the longer learned entry wins, ties allow
     */
    public static boolean isBlocked(String domain, int mode,
                                    Set<String> learnedBlock,
                                    Set<String> learnedAllow) {
        String d = normalize(domain);
        if (d.isEmpty() || !d.contains(".")) return false;

        int learnedBlockLen = learnedBlock == null
                ? -1 : longestMatch(learnedBlock, d);
        int learnedAllowLen = learnedAllow == null
                ? -1 : longestMatch(learnedAllow, d);
        if (learnedAllowLen >= 0 && learnedAllowLen >= learnedBlockLen) {
            return false;
        }
        if (learnedBlockLen >= 0) return true;

        int whiteLen = longestMatch(WHITE_SET, d);
        Set<String> blockSet = (mode == MODE_STRONG || mode == MODE_FULL)
                ? STRONG_SET : STANDARD_SET;
        int blockLen = longestMatch(blockSet, d);

        if (blockLen >= 0 && blockLen >= whiteLen) return true;

        int threshold = mode == MODE_SMART ? 70
                : (mode == MODE_STRONG || mode == MODE_FULL) ? 55
                : Integer.MAX_VALUE;
        if (threshold != Integer.MAX_VALUE) {
            int score = suspicionScore(d);
            if (score >= threshold && !heuristicProtected(d, score)) {
                return true;
            }
        }
        return false;
    }

    /** True when the user rescued this host with "视频打不开". */
    public static boolean isLearnedAllowed(String domain,
                                           Set<String> learnedBlock,
                                           Set<String> learnedAllow) {
        String d = normalize(domain);
        int allowLen = learnedAllow == null
                ? -1 : longestMatch(learnedAllow, d);
        int blockLen = learnedBlock == null
                ? -1 : longestMatch(learnedBlock, d);
        return allowLen >= 0 && allowLen >= blockLen;
    }

    /**
     * CNAME-cloaking check: a harmless-looking first-party host may
     * alias straight to an ad/tracker host. Stricter than the full
     * heuristic threshold — a weak stat/log label on a CDN alias
     * must not break playback, so only listed hosts, learned hosts
     * and strong ad signals (score >= 70) block here.
     */
    public static boolean isBlockedCnameTarget(String domain,
                                               Set<String> learnedBlock,
                                               Set<String> learnedAllow) {
        String d = normalize(domain);
        if (d.isEmpty() || !d.contains(".")) return false;
        int learnedBlockLen = learnedBlock == null
                ? -1 : longestMatch(learnedBlock, d);
        int learnedAllowLen = learnedAllow == null
                ? -1 : longestMatch(learnedAllow, d);
        if (learnedAllowLen >= 0 && learnedAllowLen >= learnedBlockLen) {
            return false;
        }
        if (learnedBlockLen >= 0) return true;
        int whiteLen = longestMatch(WHITE_SET, d);
        int blockLen = longestMatch(STRONG_SET, d);
        if (blockLen >= 0 && blockLen >= whiteLen) return true;
        int score = suspicionScore(d);
        return score >= 70 && !heuristicProtected(d, score);
    }
}
