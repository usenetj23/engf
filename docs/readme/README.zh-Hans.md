<p align="center">
  <img src="../../Resources/AppIcon.svg" width="112" height="112" alt="eNGF标志">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>适用于macOS的Endpoint Next-Generation Firewall。</strong><br>
  规则、入侵防御、路由、DNS和安全事件，保护运行它的Mac。
</p>

<p align="center">
  <a href="https://github.com/usenetj23/engf/releases/latest">下载</a> |
  <a href="../FEATURES.md">所有功能</a> |
  <a href="COMPARISON.zh-Hans.md">比较</a> |
  <a href="../PRIVACY.md">隐私</a>
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  <a href="README.de.md">Deutsch</a> |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  <a href="README.it.md">Italiano</a> |
  <a href="README.pl.md">Polski</a> |
  简体中文
</p>

本文为译文，如有出入，以[英文版](../../README.md)为准。

<p align="center">
  <img src="../images/0.6.0/tour.webp" alt="eNGF导览：规则、入侵检测、安全事件、已知漏洞、CIS基准、路由、网络、地球仪和含有密钥的文件"><br>
  <a href="../images/0.6.0/tour.mp4?raw=true">下载影片</a> (MP4)
</p>

大多数Mac防火墙只回答一个问题：这个App可以连接吗？eNGF的工作方式类似网络防火墙，但只针对一台Mac。它对传出和传入连接应用规则，寻找入侵迹象并可加以阻止，控制路由和DNS，并将发现的问题归并为安全事件。它还能看到网络设备看不到的内容：连接背后是哪个程序、是什么启动了它，以及在你开启相应功能后，它读取了哪些含有密码和密钥的文件。

适用于macOS 15或更高版本。窗口是原生的（SwiftUI和AppKit），核心用Rust编写。

- **免费，包含所有功能**。无账户，无使用分析，无eNGF服务器。欢迎捐赠。
- **一个完整的系统，而不只是过滤器**：采用Suricata和Snort风格规则的IDS与IPS、检测、带有MITRE ATT&CK技术的安全事件、每个App的已知漏洞（CVE）、按CIS基准检查这台Mac、带断网保护的路由、DNS保护、syslog和受管理的设置。
- **规则可按需精确设定**：程序、开发者、脚本、主机、国家/地区、端口、网络、VPN或时间。
- **看到的不只是地址**：谁启动了程序，哪条规则作出了决定及其原因，还有协议、追踪器、信标和扫描。
- **使用你的语言**：英语、中文（简体）、法语、德语、意大利语、波兰语和西班牙语，覆盖每个窗口、询问和报告。
- **默认离线**：地图、国家/地区和追踪器数据都在App内。在你设置之前，查询和AI均处于关闭状态。
- **明确的限制**：它保护运行它的Mac，而不是整个网络，也不解密TLS。许多更深入的保护在你开启之前处于关闭状态。

**0.6.1版是测试版本**。它已在日常使用，但仍可能有不完善之处。稳定版本计划为1.0。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/language-zh-hans-dark.webp">
  <img src="../images/0.6.0/language-zh-hans-light.webp" alt="“网络监视器”：按App显示的实时连接，上方是图表，旁边是决定所选连接的规则">
</picture>

## 地图是一个地球仪

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-dark.webp">
  <img src="../images/0.6.0/map-light.webp" alt="显示为地球仪的地图，已选择与美国的连接，下方是时间线，旁边是国家/地区">
</picture>

由eNGF自行绘制，背后没有任何地图服务。你可以转动它，放大到某个城市，或将它展开为平面地图。线条的粗细对应其传输的数据量，光点沿着当前正在使用的线条移动。**回放**可重现最近几小时或几天的情况，任何国家/地区都可以单独查看或阻止。

<details>
<summary>平面地图</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-flat-dark.webp">
  <img src="../images/0.6.0/map-flat-light.webp" alt="平面世界地图上的相同连接">
</picture>

</details>

## 谁与谁通信的关系图

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-all-dark.webp">
  <img src="../images/0.6.0/traffic-graph-all-light.webp" alt="流量关系图：这台Mac位于中间，一侧是本地网络的设备，另一侧是App及其服务器">
</picture>

一侧是你的本地网络，另一侧是互联网，也可以单独显示其中之一。可按App、国家/地区、网络或流量种类分组，点按即可打开一个组，并可从任意一点创建规则。

<details>
<summary>以路由器为中心的本地网络</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-lan-dark.webp">
  <img src="../images/0.6.0/traffic-graph-lan-light.webp" alt="本地网络的流量关系图：路由器周围是电脑、手机、电视、智能家居、打印机和存储设备">
</picture>

</details>

## 流量，以及异常之处

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-dark.webp">
  <img src="../images/0.6.0/traffic-light.webp" alt="“流量”：当前速度、与前一天相比的总计、标有编号峰值的图表，以及从App到网站的流向">
</picture>

当前速度与峰值的对比，总计与上一时间段的对比，最大的几次激增及造成它们的程序，以及从程序经国家/地区到网站的流向。最多保留12个月的历史记录。

## 没有合适的规则时询问

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/alert-dark.webp">
  <img src="../images/0.6.0/alert-light.webp" width="420" alt="一个连接询问，询问是否允许Code连接到GitHub，并附有从规则中学到的建议">
</picture>

连接会等待你的回答：仅一次、一段时间或永久。询问中会显示程序及其签名、服务器及其网络和国家/地区，以及你自己的规则给出的建议。点按一次即可向AbuseIPDB、VirusTotal等服务查询，或询问你自己的AI模型，模型也可以在你的Mac上运行。

## 规则

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/rules-dark.webp">
  <img src="../images/0.6.0/rules-light.webp" alt="按App列出的规则及其匹配次数和流量，以及一条规则的检查器">
</picture>

最具体的规则优先，也可以像网络防火墙那样从上到下评估。**预览影响**会在你保存之前显示规则将带来的变化，有风险的更改若未确认保留则会被撤销。此外还有VPN断网保护、随网络切换的配置方案、可跟随DNS别名的阻止列表、经由接口或代理的路由，以及从Little Snitch、LuLu和OpenSnitch导入。App关闭时规则仍然适用，此时未知连接是允许还是阻止由你选择。

## 你的程序中的已知漏洞

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/flaws-dark.webp">
  <img src="../images/0.6.0/flaws-light.webp" alt="“网络监视器”：Python旁边显示已知漏洞的数量，详细信息中显示其版本、支持情况和漏洞">
</picture>

显示进行连接或监听的程序的版本、支持期限及其已知漏洞，最严重的排在最前。Python、Node.js、OpenSSL和curl会在你的Mac上与公开列表比对；对于任何其他程序，**在线检查**会向NVD和OSV查询，且仅在你点按时进行。列表在你打开之前处于关闭状态。

## 检测

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/detections-dark.webp">
  <img src="../images/0.6.0/detections-light.webp" alt="“检测”：各检测项的优先级及其可以阻止的内容，以及所选检测项的发现项">
</picture>

超过40个检测项，从信标和DNS隧道，到异常上传、新的监听端口、以明文发送的API密钥和工业协议，均标有ATT&CK技术，并归并为安全事件。每个检测项都可以发出通知、进行阻止或发送到syslog。Suricata和Snort风格的规则可在实时连接上运行（仅支持部分规则）。不会解密任何内容。

## AI App可以请求，由你决定

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/ai-question-dark.webp">
  <img src="../images/0.6.1/ai-question-light.webp" width="420" alt="eNGF询问是否可以执行AI App提议的更改">
</picture>

借助`engfctl`中的MCP服务器，Claude Desktop、Claude Code和其他AI App可以读取状态、规则、日志和发现项，并提议更改。每项更改都要等待你在eNGF中点按确认。它不打开任何端口，并且默认关闭（[设置方法](../MCP.md)）。

你的Mac上的AI也受到监视：**本地模型**显示Ollama、LM Studio等以及由它们启动的程序向互联网发送了什么，并可用一个开关加以阻止。eNGF还会列出你的工具所使用的MCP服务器，以及其设置中的风险。

## 菜单栏

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/menu-bar-panel-dark.webp">
  <img src="../images/0.6.0/menu-bar-panel-light.webp" alt="菜单栏面板：标准布局、包含所选分区和小组件的布局，以及小组件编辑器">
</picture>

一个由你自行编排的面板，以及一个可显示速度、图表、计量表或仅显示图标的菜单栏项目。[所有外观](../FEATURES.md#menu-bar)。

## 更多窗口

<details>
<summary>日志</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/logs-dark.webp">
  <img src="../images/0.6.0/logs-light.webp" alt="“日志”窗口，显示最新的连接以及决定每个连接的规则">
</picture>

</details>

<details>
<summary>配置概览</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/configuration-overview-dark.webp">
  <img src="../images/0.6.0/configuration-overview-light.webp" alt="“配置概览”，包含过滤、检测、DNS和流量控制">
</picture>

</details>

<details>
<summary>配置方案</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/profiles-dark.webp">
  <img src="../images/0.6.0/profiles-light.webp" alt="“家”配置方案及其行为和自动切换">
</picture>

</details>

<details>
<summary>设置：通用、保护和警报</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-general-dark.webp">
  <img src="../images/0.6.1/settings-general-light.webp" width="620" alt="“设置”>“通用”，包含菜单栏选项">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-protection-dark.webp">
  <img src="../images/0.6.1/settings-protection-light.webp" width="620" alt="“设置”>“保护”">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/settings-alerts-dark.webp">
  <img src="../images/0.6.0/settings-alerts-light.webp" width="620" alt="“设置”>“警报”">
</picture>

</details>

窗口中显示的是一台真实Mac的数据，已缩减为知名的程序和服务器。本地网络的设备和菜单栏中的流量是虚构的。图片会跟随你的浅色或深色外观。

App中还有：支持DoT、DoH和DoQ的DNS保护、数据包捕获、hosts文件配置方案、局域网设备、网络工具、PDF报告、桌面小组件、Mac之间的加密同步，以及`engfctl`命令行。请参阅[所有功能](../FEATURES.md)。

## 快速

规则引擎、流量统计、搜索、阻止列表、检测器和解析器均用Rust编写，不使用第三方crate。

| | 0.2.1 | 0.3.0 |
|---|---|---|
| 决定一个连接，1,600条规则 | 47 µs | 3 µs |
| 加载572,000个阻止列表条目 | 1.9 s | 0.3 s |
| “网络监视器”，打开繁忙一周的数据 | 一个CPU核心的16% | 2.5% |
| 打开50 MB的捕获记录 | 1.1 s | 0.06 s |

开发期间在一台Mac上测得。

## eNGF与其他工具的比较

| | eNGF | Little Snitch | LuLu | Egron |
|---|---|---|---|---|
| 源代码 | AGPL-3.0-or-later | 商业软件 | GPL-3.0 | AGPL-3.0-or-later |
| 价格 | 免费，接受捐赠 | 付费 | 免费 | 免费，部分功能需一次性付费 |
| 传入连接 | 是 | 是 | 否 | 是 |
| 按国家/地区设定规则 | 是 | 否 | 否 | 是 |
| 询问中的信誉查询和AI结论 | 是 | 通过厂商提供的AI（付费功能） | 在浏览器中打开VirusTotal | 否 |
| 在自己的Mac上运行的AI | 是 | 否 | 否 | 否 |
| 从上到下的规则顺序 | 可选 | 否 | 否 | 否 |
| 加密DNS | DoT、DoH、DoQ | DoT、DoH、DoQ | 否 | DoT、DoH、DoQ |
| 管理hosts文件 | 是 | 未说明 | 否 | 否 |
| 订阅的规则组 | 拒绝规则和列表 | 是 | 否 | 是（付费功能） |
| 程序的已知漏洞（CVE） | 是 | 未说明 | 否 | 否 |
| App关闭时的未知连接 | 允许，或按你的选择阻止 | macOS更新期间阻止；其他情况未说明 | 允许 | 允许，或按你的选择阻止 |
| 阻止列表跟随DNS别名 | 是（默认关闭） | 未说明 | 否 | 否 |
| 面向AI App的服务器（MCP） | 是（默认关闭） | 未说明 | 否 | 否 |

依据各项目自己的页面和开放源代码（2026年12月），而非测试。[完整比较](COMPARISON.zh-Hans.md)涵盖十二款工具，并列出eNGF没有的功能。

## 安装

eNGF可在macOS 15或更高版本上运行，搭载Apple芯片和Intel处理器的Mac使用同一个下载文件。**Intel：已构建，但未在真实的Mac上测试**。如果你使用这类Mac，请[报告](https://github.com/usenetj23/engf/issues)哪些功能正常，哪些不正常。

1. 从[最新版本](https://github.com/usenetj23/engf/releases/latest)下载磁盘映像，并将**eNGF**拖到**应用程序**文件夹。macOS仅从该处运行过滤器。
2. 打开它，在**系统设置 › 通用 › 登录项与扩展 › 网络扩展**中允许该扩展，然后允许内容过滤器。

在此之前，eNGF仅进行监视，无法阻止。它会自行更新。若要移除，请在eNGF菜单中选取**卸载eNGF…**（[手动卸载](../../UNINSTALL.md)）。

若要自行构建，你需要Xcode、Rust以及具有Network Extension功能的Apple开发者团队：请参阅[CONTRIBUTING.md](../../CONTRIBUTING.md)。

### 验证下载文件

```bash
gh release verify-asset v0.6.1 eNGF-0.6.1.dmg -R usenetj23/engf
shasum -a 256 eNGF-0.6.1.dmg
spctl -a -vv /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

校验和位于版本发布页面中。官方构建版本会显示`source=Notarized Developer ID`和`TeamIdentifier=2A2899WYBX`。

## 隐私

规则、历史记录和设置都保留在你的Mac上。eNGF每天检查一次自身更新（可以关闭），除此之外，仅为你打开或启动的功能连接到其他地方。[docs/PRIVACY.md](../PRIVACY.md)列出了它可能建立的每个连接，以及每个连接的对方会收到什么。

## 支持与贡献

eNGF是免费的，所有功能无需付费即可使用。如果你想支持它：[GitHub Sponsors](https://github.com/sponsors/usenetj23)。

请参阅[CONTRIBUTING.md](../../CONTRIBUTING.md)和[行为准则](../../CODE_OF_CONDUCT.md)。请按照[SECURITY.md](../../SECURITY.md)中的说明私下报告安全问题。[docs/RULES.md](../RULES.md)介绍规则的匹配方式。

## 致谢与许可证

eNGF源自[Egron](https://github.com/Azzurriii/egron)，并使用了根据[Wiretap](https://github.com/aixisstudio/Wiretap)重写的检测器。IP地理位置和网络数据由[DB-IP](https://db-ip.com)提供（CC BY 4.0）。地球仪的外观受到[Orbite](https://github.com/MatisMLDR/Orbite)的启发。[NOTICE.md](../../NOTICE.md)列出了所有来自他人的代码和数据。

[GNU Affero General Public License v3.0或更高版本](../../LICENSE)。有关名称和图标，请参阅[TRADEMARKS.md](../../TRADEMARKS.md)。
