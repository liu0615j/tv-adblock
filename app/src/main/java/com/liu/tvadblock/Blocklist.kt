package com.liu.tvadblock

/**
 * Built-in ad / tracking domain blocklist.
 *
 * Matching rule (see [isBlocked]): a queried domain is blocked when it is
 * exactly one of these entries, or ends with "." + entry (so an entry also
 * covers all of its sub-domains, e.g. "doubleclick.net" blocks
 * "googleads.g.doubleclick.net").
 *
 * To update the list, edit the sets below and rebuild. No network fetch of
 * a remote list is done at runtime, so the app works offline.
 */
object Blocklist {

    /** Xiaomi / MIUI system-ad domains (the main target on Xiaomi TV). */
    val xiaomi = setOf(
        "ad.xiaomi.com",
        "api.ad.xiaomi.com",
        "ad.mi.com",
        "api.ad.mi.com",
        "sdkconfig.ad.xiaomi.com",
        "sdkconfig.ad.mi.com",
        "sdk.ad.xiaomi.com",
        "adapi.xiaomi.com",
        "adservice.xiaomi.com",
        "cdn.ad.xiaomi.com",
        "log.ad.xiaomi.com",
        "monitor.ad.xiaomi.com",
        "e.ad.xiaomi.com",
        "t.ad.xiaomi.com",
        "tracking.mi.com",
        "data.mistat.xiaomi.com",
        "mistat.xiaomi.com",
        "api.mistat.xiaomi.com",
        "stats.xiaomi.com",
        "sdkconfig.ad.xiaomi.net",
        "ad.xiaomi.net",
        "miui.ad.xiaomi.com",
        "api.ad.intl.xiaomi.com",
        "new.api.ad.xiaomi.com"
    )

    /** Google / global ad & tracking domains. */
    val google = setOf(
        "doubleclick.net",
        "googleads.g.doubleclick.net",
        "googlesyndication.com",
        "pagead2.googlesyndication.com",
        "adservice.google.com",
        "ads.google.com",
        "google-analytics.com",
        "analytics.google.com",
        "googletagmanager.com",
        "googletagservices.com",
        "admob.com",
        "adsense.google.com",
        "adwords.google.com",
        "gstatic.com",
        "imasdk.googleapis.com",
        "ads.youtube.com"
    )

    /** Common Chinese video / splash-screen / SDK ad domains. */
    val chinaAds = setOf(
        // Ad SDKs / exchanges
        "ads.mopub.com",
        "adsdk.qq.com",
        "adservice.qq.com",
        "ads.qq.com",
        "ad.qq.com",
        "e.qq.com",
        "adservice.sina.com.cn",
        "ads.sina.com.cn",
        "ad.baidu.com",
        "pos.baidu.com",
        "cpro.baidu.com",
        "mobads.baidu.com",
        "adservice.baidu.com",
        "ads.360.cn",
        "ad.360.cn",
        "ads.uc.cn",
        "ad.uc.cn",
        "ads.alipay.com",
        "ad.alipay.com",
        "ads.taobao.com",
        "ad.taobao.com",
        "tanx.com",
        "alimama.com",
        "mmstat.com",
        "adservice.iqiyi.com",
        "ads.iqiyi.com",
        "ad.iqiyi.com",
        "ads.youku.com",
        "ad.youku.com",
        "atm.youku.com",
        "ads.tencent.com",
        "ad.tencent.com",
        "l.qq.com",
        "adservice.toutiao.com",
        "ads.toutiao.com",
        "ad.toutiao.com",
        "pangolin-sdk-toutiao.com",
        "ads.bytedance.com",
        "ad.bytedance.com",
        "ads.miaozhen.com",
        "ads.union.com",
        "adservice.sohu.com",
        "ads.sohu.com",
        "ad.sohu.com",
        "adservice.letv.com",
        "ads.letv.com",
        "ad.letv.com",
        "adservice.mgtv.com",
        "ads.mgtv.com",
        "ad.mgtv.com",
        "adservice.bilibili.com",
        "ads.bilibili.com",
        "cm.bilibili.com",
        // Generic tracking / analytics SDKs
        "umeng.com",
        "umtrack.com",
        "umengcloud.com",
        "talkingdata.com",
        "talkingdata.net",
        "bugly.qq.com",
        "getui.com",
        "igexin.com",
        "jpush.cn",
        "push.zhihu.com",
        "log.mmstat.com",
        "adlog.com"
    )

    /** Other well-known ad networks (suffix-matched). */
    val other = setOf(
        "amazon-adsystem.com",
        "adsystem.com",
        "advertising.com",
        "adnxs.com",
        "criteo.com",
        "criteo.net",
        "pubmatic.com",
        "rubiconproject.com",
        "moatads.com",
        "scorecardresearch.com",
        "quantserve.com",
        "outbrain.com",
        "taboola.com",
        "unityads.unity3d.com",
        "applovin.com",
        "vungle.com",
        "chartboost.com",
        "inmobi.com",
        "flurry.com",
        "adjust.com",
        "appsflyer.com",
        "branch.io",
        "sentry.io"
    )

    val all: Set<String> = xiaomi + google + chinaAds + other

    /** Domains containing one of these fragments are also blocked. */
    private val containsFragments = listOf(
        ".ads.",
        ".adservice.",
        ".adtracking.",
        "adservice",
        "adtracker"
    )

    fun isBlocked(domain: String): Boolean {
        val d = domain.trim().lowercase().removeSuffix(".")
        if (d.isEmpty()) return false
        if (all.contains(d)) return true
        for (entry in all) {
            if (d.endsWith(".$entry")) return true
        }
        for (frag in containsFragments) {
            if (d.contains(frag)) return true
        }
        // "ads.<something>" at the start, e.g. ads.example.com
        if (d.startsWith("ads.") || d.startsWith("ad.")) return true
        return false
    }

    fun counts(): String =
        "小米 ${xiaomi.size} 个 / 谷歌 ${google.size} 个 / 国内 ${chinaAds.size} 个 / 其他 ${other.size} 个 / 合计 ${all.size} 个"
}
