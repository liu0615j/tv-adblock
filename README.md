# 电视去广告（小米电视去广告）

小米电视去广告，拦截系统广告和视频广告，安卓电视可用。

一句话原理：广告都是从固定的地址加载的。这个 App 在电视上开一个本地 VPN，
只拦截 DNS 请求：查到广告域名，就直接返回 `0.0.0.0`，广告加载不出来；
正常的域名就转发给上游 DNS（阿里 223.5.5.5、114.114.114.114、谷歌 8.8.8.8）
正常解析，不影响看视频、联网。

- 开源协议：MIT（见 `LICENSE` 文件），可以自由使用、修改、分享。
- 隐私：不收集、不上传任何数据。去广告名单是内置在 App 里的，
  运行时不联网下载名单。
- 包名：`com.liu.tvadblock`，版本 1.0，最低支持安卓 5.0（小米电视都能装）。

## 安装到小米电视

安装包就是仓库里的 `tv-adblock.apk`（约 681K）。

**方法一：U盘（最稳）**

1. 把 `tv-adblock.apk` 拷到 U 盘里。
2. U 盘插到电视的 USB 口上。
3. 电视上打开「高清播放器」或「文件管理」，找到 U 盘里的 `tv-adblock.apk`，
   点安装。
4. 如果电视提示「禁止安装未知来源」，去：设置 → 账号与安全 →
   允许安装未知来源（有的机型在：设置 → 安全 → 未知来源），打开，
   再回来点安装。

**方法二：手机传文件**

手机装「小米电视助手」App，和电视连同一个 Wi-Fi，
在 App 里把 `tv-adblock.apk` 传到电视上安装。

## 打开使用

1. 电视上打开「电视去广告」。
2. 用遥控器按 **OK 键**点「开启去广告」。
3. 第一次会弹出系统提示「是否允许建立 VPN 连接」，选「确定」。
4. 界面显示「状态：已开启，正在拦截」，就好了。
5. 再按一次 OK 可以关闭。平时开着就行，不用每次都点。

界面上会显示：已经拦截了多少个广告请求，最近拦截的是哪个域名。
数字在涨，就说明正在起作用。

## 能去掉什么，去不掉什么

能去掉的：

- 小米系统广告、桌面推荐里的广告（名单里有 24 个小米广告域名，
  如 `ad.xiaomi.com`、`api.ad.xiaomi.com`、`ad.mi.com`、
  `sdkconfig.ad.xiaomi.com` 等）。
- 很多视频 App 的开屏广告、横幅广告（名单里还有谷歌广告、
  国内视频和广告平台共 104 个域名，后缀匹配，子域名也算在内，
  合计 128 个域名规则）。

去不掉的（实话）：

- 部分开机广告是写死在电视系统里的，DNS 拦不住。
- 视频中间插播的广告，如果和正片走同一个域名，也拦不住，
  拦了会把正片一起拦掉。
- 只拦域名，不改视频内容。

## 测试建议

1. 先不装这个 App，打开一个有开屏广告的 App，记一下有没有广告。
2. 装好、开启后，再打开同一个 App，对比一下。
3. 回到「电视去广告」界面，看「已拦截」数字是不是在涨，
   「最近拦截」里是不是出现了广告域名。
4. 如果某个 App 的广告还在，把那个 App 的名字告诉我，
   我再把它的广告域名加进名单。
5. 如果开了之后某个 App 打不开或视频放不出来，先把开关关掉，
   再告诉我，我排查是不是误拦了。

## 更新记录

以后每次改动都在这里记一行（日期 + 改了什么）。

- 2026-12-06 v1.0：第一版。小米电视能装能打开；VpnService 拦截 DNS，
  广告域名返回 0.0.0.0，正常域名转发到 223.5.5.5 / 114.114.114.114 / 8.8.8.8；
  内置名单 128 个域名规则（小米 24 个、谷歌 16 个、国内视频和广告平台 65 个、
  其他广告平台 23 个，后缀匹配）；遥控器大字体界面，一个开/关按钮，
  显示已拦截数量和最近拦截的域名。

## 怎么改去广告名单

名单在 `app/src/main/java/com/liu/tvadblock/Blocklist.kt` 里，
分四组：`xiaomi`（小米）、`google`（谷歌）、`chinaAds`（国内）、`other`（其他）。
加一行域名就行，子域名会自动一起拦（比如写 `doubleclick.net`，
`googleads.g.doubleclick.net` 也会被拦）。
改完重新编译，见下面。

## 自己编译

需要 JDK 17 + Android SDK（platform android-34、build-tools 34.0.0）。

**方法一：Gradle（推荐，自己的电脑上用）**

```bash
./gradlew :app:assembleDebug
# 安装包在 app/build/outputs/apk/debug/app-debug.apk
```

**方法二：手动编译（不用 Gradle，适合 Gradle 跑不起来的环境）**

```bash
ANDROID_HOME=$HOME/android-sdk KOTLINC_HOME=$HOME/tools/kotlinc ./build-manual.sh
# 安装包在 build/manual/tv-adblock-debug.apk
```

手动编译的步骤是：aapt2 编译资源和链接 → kotlinc 编译源码 →
javac 编译 R.java → d8 生成 dex → 加进 APK → zipalign → apksigner 签名。
签名用的是本地生成的 debug keystore（`build/manual/debug.keystore`），
不要把它传到 GitHub 上。

## 文件说明

| 文件 | 说明 |
| --- | --- |
| `tv-adblock.apk` | 编译好的安装包，直接装到电视上 |
| `app/src/main/java/com/liu/tvadblock/MainActivity.kt` | 电视主界面（大字体、遥控器操作、开/关按钮） |
| `app/src/main/java/com/liu/tvadblock/AdBlockVpnService.kt` | 真正干活的服务：VpnService 拦截 DNS |
| `app/src/main/java/com/liu/tvadblock/Blocklist.kt` | 去广告域名名单（128 条规则） |
| `app/src/main/java/com/liu/tvadblock/DnsUtils.kt` | DNS 解析、造 0.0.0.0 回答、拼回数据包 |
| `app/src/main/AndroidManifest.xml` | 清单：电视启动入口、VPN 服务声明 |
| `build-manual.sh` | 不用 Gradle 的手动编译脚本 |
| `LICENSE` | MIT 开源协议 |
