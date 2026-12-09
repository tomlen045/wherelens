# wherelens · 文件来源溯源考古镜 🔍

**你以为「下载完就忘了从哪下的」——其实 macOS 从来没忘：每个带隔离属性的文件，xattr 里都躺着两笔账。**

`com.apple.quarantine` 记着「谁在何时下的」，`com.apple.metadata:kMDItemWhereFroms`
记着「从哪个 URL 下来的」。Finder 不给你看，Spotlight 不给你搜，
wherelens 把这两笔账一次翻底，给出 10 类判决。

```
$ wherelens ~/Downloads
scanned=197667  quarantined=31793  with-wherefroms=255  no-quar=165874  skipped=0
[WL-01] 来源域名排行（下载行为画像）
    58  liblibart.example
    26  github.com
[WL-08] 下载时间线（按月分层考古）
  2026-07  26023 ########################################
[WL-10] 冒充品牌域名（含品牌串的野域名）: 1
[WL-02] HTTP 明文下载（可被中间人篡改）: 18
...
```

## 它回答什么问题

- 这台机器上的文件，都是从**哪些域名**进来的？（WL-01 来源画像）
- 哪些是 **HTTP 明文**拖下来的、可被中间人换过货？（WL-02）
- 哪些来源是**陌生域名**，白名单里没有？（WL-03，`--allow` 追加）
- 哪些文件**有隔离属性却没来源**——curl 下载、AirDrop 接收的典型痕迹？（WL-04）
- 哪些文件**带着隔离属性躺了 90 天以上**还没处理？（WL-05 滞留）
- 哪些文件**名字和来源扩展名对不上**——改名落地的可疑户？（WL-06）
- 来源 URL 里藏着哪些**跟踪参数**（utm/gclid/spm）——你的点击行为在裸奔？（WL-07）
- 下载行为按月分层长什么样——**时间胶囊**一目了然？（WL-08）
- 哪些是 pkg/dmg/脚本类**高危直执行类型**，从哪进来的？（WL-09）
- 哪些域名**字面上冒充品牌**（appleid-support野域、chatgpt镜像域）？（WL-10）

## 十类判决

| 编号 | 判决 | 默认阈值 |
|---|---|---|
| WL-01 | 来源域名排行（画像） | Top 10 |
| WL-02 | HTTP 明文下载 | scheme=http |
| WL-03 | 陌生来源域名 | 不在内置白名单 |
| WL-04 | 有隔离无来源（curl/AirDrop 痕迹） | 有 quarantine 无 WhereFroms |
| WL-05 | 滞留隔离文件 | 默认 90 天（`--stale-days`） |
| WL-06 | 文件名与来源扩展名不符 | URL 尾缀 ≠ 文件扩展名 |
| WL-07 | 来源 URL 带跟踪参数 | utm_*/gclid/fbclid/spm/ref… |
| WL-08 | 下载时间线按月分层 | 近 12 个月 |
| WL-09 | 高危直执行类型 | pkg/dmg/iso/exe/sh/command… |
| WL-10 | 冒充品牌域名 | 域名含品牌串且主域非官方 |

## 快速开始

```bash
# 自测（49 项不变量，一次跑全）
python3 wherelens.py --selftest

# 扫描默认下载目录（文件名自动打码）
python3 wherelens.py

# 全名 + 追加可信域 + JSON
python3 wherelens.py ~/Downloads --show-names --allow mycdn.example --json

# 滞留阈值改 30 天 + 导出打码报告
python3 wherelens.py ~/Downloads --stale-days 30 --dump-dir ~/tmp/wl_report
```

## 设计不变量

1. **全程只读**——不删、不改、不隔离任何文件；扫描前后目录逐项不变（自测断言在案）
2. **默认打码**——文件名 sha256 摘要显示（`file_94d8e138c3db.pdf`），`--show-names` 才显名；导出报告二次强制打码（双保险）
3. **dump 三重联锁**——没有 `--dump-dir` 绝不产生任何导出文件（自测断言）
4. **诚实截断**——超过 `--max-files`（默认 20 万）标记 `[TRUNCATED]`，不假装扫完
5. **IP 直连不截断**——`http://10.213.12.7:8080/x.zip` 就显示 `10.213.12.7`，截成尾巴是鬼名字（真机狗粮挖出的 bug，已带回归用例）
6. **符号链接不跟随**、权限墙文件计入 skipped 不中断

## 为什么快

每个文件两次 xattr 读取，若 fork `/usr/bin/xattr` 子进程，8 万文件 = 16 万次 fork/exec。
wherelens 用 ctypes 直调 libc `getxattr`（进程内系统调用，零第三方依赖），
真机实测 19.7 万文件全量扫描 **8 秒级**；libc 不可用时自动回退 xattr 子进程。

## 隐私边界（读我）

- WhereFroms 是**下载来源记录**，不是浏览历史；它只出现在「被下载的文件」上
- 本工具读的是你本机文件上本来就有的元数据，不联网、不上传
- 分享报告前用默认打码模式；`--show-names` 的输出自己留着看

## 透镜家族

porteye 管「谁在听」、authguard 管「谁想进来」、sudolens 管「谁能提权」、
pathlens 管「谁在替你执行」、trashlens 管「废纸篓里躺了什么」、
wxlens 管「微信收了什么」、freshlens 管「最近谁被动过」——
**wherelens 补上入站链最上游的一环：每份文件，从哪个 URL 进的门。**

## License

MIT
