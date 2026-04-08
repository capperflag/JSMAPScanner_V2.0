# JS.map Leak Scanner

一个用于扫描网站 `source map` 泄露，并自动下载、保存、还原源码的命令行工具。

当前版本支持两种工作模式：

- `scan-and-restore`
  扫描目标网站，提取页面中的 JS 资源，发现可访问的 `.map` 后自动保存并还原源码。
- `restore-only`
  直接对本地 `.map` 文件或目录进行还原，不依赖站点扫描。

## 功能概览

- 扫描页面中的同源 JS 资源，支持可选包含第三方资源
- 通过约定路径和 `sourceMappingURL` 提示发现 `.map`
- 校验 `.map` 是否为有效 source map，降低误报
- 自动下载并保存 `.map`，按域名分目录落盘
- 从本地已保存的 `.map` 还原源码
- 当 `.map` 缺少 `sourcesContent` 时，会尽量按 `sourceRoot` / `sources` 去读取本地源码或拉取可访问的源码文件
- 支持 `sections` / 嵌套 section source map
- 对已恢复产物做复用，避免重复下载和重复还原
- 支持 `--overwrite-restored` 强制重跑
- Windows 下会自动对过长的 artifact 名、map 文件名和源码输出路径做缩短回退，并保留稳定 hash 以降低命名碰撞风险
- 即使恢复失败，也会尽量保留 `metadata.json` 记录失败原因
- 支持 HTML / JSON 报告输出

## 目录结构

当前仓库中的主要文件：

- [scanner.py](/d:/jsmapscanner/scanner.py)
  核心扫描、下载、恢复逻辑和 CLI 入口
- [input_loader.py](/d:/jsmapscanner/input_loader.py)
  URL / 本地 `.map` 输入加载
- [reporting.py](/d:/jsmapscanner/reporting.py)
  `restore-only` 的 summary 和 HTML / JSON 报表
- [README.md](/d:/jsmapscanner/README.md)
  使用说明和参数文档

## 环境要求

- Python 3
- `aiohttp`

安装依赖：

```bash
pip install aiohttp
```

## 快速开始

扫描单个站点并自动还原源码：

```bash
python scanner.py -u https://example.com -o results.html
```

批量扫描 URL 列表：

```bash
python scanner.py -f 1.txt -o results.json
```

直接还原单个本地 `.map`：

```bash
python scanner.py --map-file D:\path\to\app.js.map -o restore.json
```

批量还原目录下所有 `.map`：

```bash
python scanner.py --map-dir D:\maps -o restore.html
```

查看帮助：

```bash
python scanner.py --help
```

## 命令参数

### 输入源

- `-u, --url`
  扫描单个 URL
- `-f, --file`
  从文件读取 URL，一行一个
- `--map-file`
  直接还原一个本地 source map 文件
- `--map-dir`
  递归还原目录下所有 `.map` 文件

以上 4 个参数互斥，必须选择一个。

### 通用输出

- `-o, --output`
  报告输出文件；支持 `.json` 和 `.html`

### 扫描相关

- `-c, --concurrency`
  站点级并发数，默认 `20`
- `--asset-concurrency`
  JS / map 检查并发数，默认 `4 x site concurrency`，最小 `40`
- `-t, --timeout`
  请求超时秒数，默认 `15`
- `-d, --delay`
  map 检查之间的延迟秒数，默认 `0`
- `--include-third-party`
  扫描第三方 JS 资源；默认只扫描同源 / 同主域资源
- `--max-html-bytes`
  入口 HTML 最大读取字节数；`0` 表示不限制，默认 `0`
- `--max-map-bytes`
  source map 校验阶段的最大读取字节数；`0` 表示不限制，默认 `0`
- `--js-hint-bytes`
  从 JS 尾部读取 `sourceMappingURL` 提示时的最大字节数，默认 `16384`
- `--max-full-js-hint-bytes`
  当尾部范围读取不足以发现 `sourceMappingURL` 时，回退为完整读取 JS 的最大字节数；`0` 表示不限制，默认 `0`
- `--retries`
  瞬时网络 / 服务端错误的重试次数，默认 `1`
- `--per-host-concurrency`
  单 Host 最大并发数，默认 `6`

说明：

- 扫描模式下，请求超时和重试是按单次请求生效的，不是按整站点生效
- 当长时间没有新进度时，程序会自动输出当前仍在扫描的站点和已运行秒数，便于判断是慢站点重试中，还是程序真的异常
- 如果你在扫描过程中按 `Ctrl+C` 中断，程序会尽量把当前已完成部分保存成报告，避免长时间扫描结果丢失

### 还原相关

- `--restore-root`
  下载的 `.map` 和恢复后的源码输出目录，默认 `restored_sources`
- `--max-restore-map-bytes`
  单个 `.map` 最大下载 / 读取字节数；`0` 表示不限制，默认 `0`
- `--restore-timeout`
  `.map` 下载和缺失源码补源时的请求超时；`0` 表示自动使用更宽松的恢复超时，默认至少 `30s`
- `--no-restore-sources`
  只扫描泄露，不下载 `.map`、不还原源码
- `--overwrite-restored`
  不复用旧产物，强制重新下载 / 重新还原

## 输出目录

默认恢复产物会按域名保存到：

```text
restored_sources/
  example.com/
    app.js.map_<hash>/
      app.js.map
      metadata.json
      sources/
        src/
          app.ts
      _sections/
        chunk.js.map_<hash>.map
```

本地 `restore-only` 且输入文件不在现有 artifact 目录下时，默认会落到：

```text
restored_sources/
  local-files/
    app.js.map_<hash>/
      app.js.map
      metadata.json
      sources/
        ...
```

说明：

- 顶层目录按域名分开；本地独立 `.map` 默认归到 `local-files`
- 每个 `.map` 会生成一个独立 artifact 目录，避免不同 bundle 互相覆盖
- `metadata.json` 记录恢复状态、原始来源、已恢复文件、缺失文件、写入错误和未解析 section
- `_sections/` 用于保存外部 section map
- Windows 下如果路径过长，artifact 名、map 文件名或源码输出路径可能会自动缩短，并附加稳定 hash
- 极长源码路径会优先尝试保留原始目录结构；必要时会回退到 `_long_paths/` 目录下的短路径

## 两种模式说明

### 1. scan-and-restore

流程：

1. 请求站点首页
2. 提取页面中的 JS 资源
3. 尝试发现对应 `.map`
4. 校验 `.map` 是否有效
5. 下载 `.map`
6. 保存并还原源码
7. 输出扫描报告

适合：

- 直接从目标站点批量发现泄露
- 想要边扫描边落盘还原

### 2. restore-only

流程：

1. 读取本地 `.map` 文件或目录
2. 校验 source map
3. 保存到标准 artifact 目录
4. 还原源码
5. 输出恢复报告

适合：

- 已经收集到一批 `.map`
- 想离线重跑恢复
- 想复用已有 artifact 目录

## 复用与覆盖策略

默认会尽量复用已有恢复产物：

- 扫描模式下，会结合 `ETag`、`Last-Modified` 和内容 hash 判断是否需要重新下载
- 本地 `restore-only` 会根据 `.map` 文件 hash 判断是否可以复用
- 如果已有 `metadata.json` 但恢复目录不完整，会自动补恢复
- 如果之前恢复失败，但 artifact 目录里还保留了 `.map`，下次仍会尝试继续恢复

使用 `--overwrite-restored` 时：

- 会清理旧的 `sources/` 和 `_sections/`
- 会重新保存 `.map`
- 会重新生成 `metadata.json`

## 恢复状态说明

`metadata.json` 和报告中会出现以下恢复状态：

- `restored`
  已恢复源码，且没有缺失源码、未解析 section 或写入错误
- `partial`
  已恢复部分源码，但同时存在缺失源码、未解析 section 或文件写入错误
- `metadata_only`
  `.map` 有效且 artifact 已保存，但没有任何源码文件成功落盘；常见于 `.map` 仅包含元数据、缺少可恢复源码内容，或恢复后没有可写出的源码文件
- `failed`
  `.map` 无效、下载失败、读取失败，或在尚未成功恢复任何源码前就发生致命错误

常见字段：

- `saved_map_path`
  落盘后的 `.map` 文件路径
- `restored_source_root`
  恢复后的源码根目录
- `restored_files`
  已写入的源码文件列表
- `missing_sources`
  缺失源码项；可能是 `sourcesContent` 本身为空，也可能是某个文件未能写入
- `write_errors`
  文件写入阶段的错误摘要
- `restore_error`
  本次 artifact 的整体恢复错误摘要；常见于 `partial` 或 `failed`，HTML 报告里也会显示截断预览

## 报告说明

### 扫描模式报告

输出内容包括：

- 总扫描数
- 泄露数 / 可疑数 / 清洁数 / 失败数
- `restored` / `partial` / `metadata_only` / `restore_failed`
- 未解析 section 数
- 每个命中的 map URL、恢复状态、artifact 目录和恢复错误预览

### restore-only 报告

输出内容包括：

- 总 map 数
- `restored` / `partial` / `metadata_only` / `failed`
- `reused`
- 未解析 section 数
- 每个本地 `.map` 对应的恢复目录、恢复数量和错误信息

## 测试

当前仓库未附带自动化测试文件。

如果后续需要补回回归测试，建议优先覆盖这些场景：

- 无效 `sections` source map 校验
- 本地嵌套 section 恢复
- 本地 `.map` 内容变更导致重新恢复
- `--overwrite-restored` 清理旧源码和旧 section
- `restore-only` 并发恢复后结果顺序稳定
- 本地大 `.map` 文件大小限制
- Windows 长路径回退后仍能正确落盘
- 失败恢复也会保留 `metadata.json`

## 已知行为 / 限制

- `source map` 能否完整还原，取决于 `.map` 是否带有 `sourcesContent`，以及外部 section 是否可访问
- 如果 `.map` 没有 `sourcesContent`，工具会继续尝试从本地相对路径或可解析的 Web 路径补源；但像 `webpack:///...` 这类虚拟路径是否能补回，仍取决于目标文件是否真实可访问
- 批量模式下，大体积 `.map` 或慢响应站点仍可能因为网络波动超时；可以通过增大 `-t`、`--restore-timeout` 和 `--retries` 提高成功率
- 当最后几个站点迟迟不结束时，通常是这些站点的 HTML / JS / `.map` 请求仍在按当前超时和重试策略等待；不是进度条本身卡死
- 如果确认只剩少量慢站点不想继续等，可以直接中断扫描；当前已完成的结果会尽量写入输出报告
- 对未能解析的外部 section，会记录到 `metadata.json` 和报告中
- 长路径回退会改变最终落盘文件名 / 目录名，但不会影响恢复状态统计；缩短后的名称仍会保留稳定 hash
- 目前扫描模式的报告逻辑仍在 [scanner.py](/d:/jsmapscanner/scanner.py) 中，后续可以继续拆分到独立模块

## 常用示例

仅扫描，不下载还原：

```bash
python scanner.py -f 1.txt -o results.json --no-restore-sources
```

覆盖已有恢复产物重新执行：

```bash
python scanner.py -u https://example.com --overwrite-restored -o results.html
```

限制恢复目录与 map 大小：

```bash
python scanner.py --map-dir D:\maps --restore-root D:\restored --max-restore-map-bytes 10485760 -o restore.json
```

对慢站点放宽恢复超时并增加重试：

```bash
python scanner.py -f 1.txt -o results.html -t 30 --restore-timeout 60 --retries 3
```

离线重跑单个已保存的 map：

```bash
python scanner.py --map-file D:\jsmapscanner\restored_sources\example.com\app.js.map_xxxxx\app.js.map -o rerun.json
```

## 兼容入口

为了兼容旧调用方式，入口仍然是：

```bash
python scanner.py ...
```

不需要改现有使用习惯。
