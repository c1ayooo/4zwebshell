# WebShell 引擎

本仓是 4zrcin 的 WebShell 引擎：一个 Go module，内含协议库（`webshell/`）与模型使用的
harness 工具（`tools/`、`extension/`）。受管 webshell 的台账（地址、协议、封存的连接材料、
存活状态）在控制面 4zrcin 里；本仓提供操作词表、协议客户端与工具，让两条执行路径共用同一套
词汇与判定。台账的存储与生命周期、管理接口、控制台页面属于外壳，见
[4zrcin 的 WebShell 文档](https://github.com/c1ayooo/4zrcin/blob/main/docs/webshell.md)。

核心约束：**操作在节点上执行**。目标看到的出口是承载运行的节点的地址，不是控制台的；
控制面只排队、等待回执、记账。连接材料只在执行体的内存里短暂存在，台账只存密文。

## 能力范围

操作词表（`webshell/ops.go`）是封闭集合，两条执行路径都只会说这五种操作：

| 操作 | 词表 | 说明 |
| --- | --- | --- |
| 存活检查 | `ping` | v2 走协议探测；legacy 以命令回显判定，未回显即失联 |
| 运行时信息 | `info` | 仅 v2 PHP 壳实现；其它壳按不支持处理 |
| 命令执行 | `exec` | 输出上限 64 KiB（`webshell.MaxOutput`），在字符边界截断并标记 |
| 文件管理 | `files` | `list/read/write/delete/rename/mkdir/chmod`；读默认 256 KiB、上限 512 KiB；写单块 ≤256 KiB，`start+offset` 支持断点续传；目录列表上限 3000 条 |
| 自删除 | `remove` | 仅 v2：先请求自删除，再独立探测复核（404/410 或协议不再响应才算消失）；legacy 无法自删除，只能人工删除后从台账移除 |

协议两种：`v2` 是 AEAD 加密通道，新壳一律用它；`legacy` 是明文参数协议（口令与命令在同一个
请求里），只用于接入手上已有的壳，不新造。

协议库里保留了内存马（Java 内存马的探测、选型、安装、卸载）、密钥轮换（`R` op）与
webshell 上传的客户端代码，但目前没有任何工具或产品接口暴露它们。

### v2 协议

- 密钥只存在于部署文件里，不随请求发送。请求与响应都走 AEAD：PHP/JSP 用 AES-256-GCM，
  ASPX（.NET Framework）用 AES-256-CBC + HMAC-SHA256（Encrypt-then-MAC）。
- 时间戳参与认证并校验 ±300 秒窗口；令牌本身作为重放键，壳侧维护内存重放缓存
  （PHP/JSP 10 分钟，ASPX 6 分钟），重放一律按 404 处理。
- 请求载体随机：每次生成壳时随机选择随机命名的 HTTP 头（`X-…`）或表单字段（`jw_…`）。
  超过 4 KiB 的令牌（比如文件分块）即使载体是 HTTP 头也走表单体，避开常见服务器的头长上限。
- 认证、解密、重放失败统一返回 404 伪装页，不带任何可区分的错误提示。
- 密钥轮换（`R` op）：新密钥写入旁路文件（PHP 还会尝试就地改写自身源码），回执用新密钥封存，
  证明壳已存下；切换后的过渡期里旧密钥仍可解响应，窗口结束即失效。
- 每次构建随机改名载荷内标识符并插入干扰注释，文件哈希随构建变化，两个壳不共享文件哈希；
  生成的文件记录 SHA-256，供核对落地内容。
- PHP 另有 auto_prepend_file 半驻留变体：不带有效令牌的请求恢复原脚本执行，站点不受影响；
  只有携带正确载体的请求被应答。
- 命令执行按目标操作系统选 `cmd.exe /c` 或 `/bin/sh -c`，并合并 stderr。响应明文是
  `OK|<gzip 标志>|<base64url 数据>|<随机填充>`，≥256 字节 gzip 压缩；解码器也接受无 gzip
  标志的旧格式，轮换或滚动升级期间保持兼容。

判活的边界：legacy 判活要求命令回显，只有页面命中部署文件的 marker 才报「可访问（未确认命令
回显）」，空 marker 永不参与判定——按地址与口令重建的壳没有 marker，任何 200 页面不得读作
存活。v2 判活区分「该文件不是本引擎生成的载荷」与「密钥或壳失效」：上传点不解析 PHP 时回显
的是载荷源码，与密钥错误是两回事，提示语会说明这一点。

文件管理器拒绝改动壳自身文件与密钥旁路文件，也拒绝删除根路径——文件管理的误操作不能弄断
自己的控制通道。

## 台账与密钥纪律

- `webshell.Credential` 是一个壳的连接材料（类型、协议、明文密钥或口令、载体）。它只走
  认证过的通道，不落盘、不进日志、不进错误文案、不进返回给模型的内容；台账只存封存形式。
- 封存用 `webshell.Sealer`：封存密钥由实例签名密钥经带标签的 HMAC-SHA256 派生。实例密钥为空
  时 Sealer 不就绪，登记拒绝服务，绝不用可推导的密钥封存；实例密钥轮换后旧行解封失败，
  明确报「重新登记」，不做兜底。
- `webshell.ShellPayload` 是一份生成的壳。口令、密钥、文件内容与构建号都以 `json:"-"` 序列化：
  载荷对象可能被日志或 API 意外带出，秘密不得随行。
- 工具的台账列表不含凭据；明文连接材料只在执行一次操作之前从控制面取一次，用完即弃。
  生成的部署文件只在登记响应里出现一次（内容含密钥），投放后不再重复。

## 两条执行路径

操作词表只有一个定义、一个执行入口（`webshell/ops.go` 的 `Op`/`Result`/`Run`），两条路径都
调用同一个 `Run`，对同一个壳的判定不会漂移：

- **模型路径**：harness 工具（见[工具](#工具)）在执行回合里自己调用 `Run`，流量从承载运行的
  节点发出；台账经平台的参与者 API 读写。
- **操作员路径**：外壳控制台直接操作，经本机命令通道或隧道节点的指令通道执行。通道、路由与
  页面属于外壳，见 [4zrcin 的 WebShell 文档](https://github.com/c1ayooo/4zrcin/blob/main/docs/webshell.md)；
  隧道节点的接入与长轮询见 [4zrcin 的节点文档](https://github.com/c1ayooo/4zrcin/blob/main/docs/nodes.md)。

## 与节点的指令协议

隧道节点经长轮询指令通道接壳操作。协议消息定义在 4zrcin 的接入服务里，载荷类型是本仓的
`webshell.Op` / `webshell.Credential` / `webshell.Result`。这是契约：只增不改。

```go
// 一次操作。Data 是写载荷，线上 base64。
type Op struct {
    Kind      string `json:"kind"`            // ping | info | exec | files | remove
    Command   string `json:"command,omitempty"`
    File      string `json:"file,omitempty"`  // list|read|write|delete|rename|mkdir|chmod
    Path      string `json:"path,omitempty"`
    Offset    int64  `json:"offset,omitempty"`
    Length    int    `json:"length,omitempty"`
    Data      []byte `json:"data,omitempty"`
    Start     bool   `json:"start,omitempty"`
    Target    string `json:"target,omitempty"`
    Mode      string `json:"mode,omitempty"`
    Recursive bool   `json:"recursive,omitempty"`
}

// 指令通道的消息。
type Directive struct {
    Seq   uint64     `json:"seq"`
    Op    string     `json:"op"`              // "uninstall" | "shell"
    Shell *ShellTask `json:"shell,omitempty"` // op=shell 时必填
}
type ShellTask struct {
    RequestID  string              `json:"request_id"`
    URL        string              `json:"url"`
    Credential webshell.Credential `json:"credential"` // 明文只走认证通道，不落盘不记日志
    Op         webshell.Op         `json:"op"`
    NotAfter   time.Time           `json:"not_after"`
}
type ShellResult struct {
    RequestID string           `json:"request_id"`
    Result    *webshell.Result `json:"result,omitempty"`
    Error     string           `json:"error,omitempty"`
}
```

顺序与语义：

1. 调用方把一个 `ShellTask` 排进目标节点的队列并等待回执，等待上限 75 秒，`NotAfter` 取同一
   时限。节点取到已过期的指令不执行，只回「已过期，未执行」——调用方已被告知超时的写操作
   不该在延迟后落地。
2. 节点长轮询取出指令即清空队列（至多一次）；节点持久化 `Seq`，旧指令重投在节点侧是空操作。
3. 节点在指令循环之外异步执行（并发上限 4，单次操作限时 2 分钟），慢目标不阻塞后续指令，
   `uninstall` 也不会被拖住。
4. 回执按 `(nodeID, requestID)` 配对：节点只能回答自己拿到的操作，别的节点无法代替回执。
5. 平台侧单节点在途操作上限 16 个，超出直接拒绝（节点忙），不无限排队。
6. 操作不重试：没等到回执就报超时，操作可能已执行。回执 POST 失败做有限次重试（指数退避）；
   节点凭据被吊销（410/401）时停止重试。
7. 指令队列与配对都在内存里：平台进程重启丢掉在途操作，调用方看到超时。

## 工具

`tools/` 提供六个类型化工具，词汇与操作台的操作表一致：`webshell_list`、`webshell_register`、
`webshell_exec`、`webshell_files`、`webshell_info`、`webshell_remove`。

每个回合，工具从会话环境取 `$ZRCIN_AGENT`（参与者 API 基址）与 `$ZRCIN_AUTH`（可直接使用的
Authorization 头；裸令牌也接受，按 Bearer 发送）。缺任一项即「本回合没有会话身份」，全部
工具不可用——不猜默认地址。

工具经参与者 API 读写台账（相对基址）：

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/shells` | 列出台账行（不含凭据） |
| GET | `/shells/{id}/credential` | 取一次操作的明文连接材料 |
| POST | `/shells` | 登记新壳或接管已有壳 |
| POST | `/shells/{id}/outcome` | 回写操作观察，供台账记账 |

### webshell_list

无参数。返回 `{"webshells": [行]}`，每行含 `id/url/type/protocol/node_id/target/source/status/
note/last_output/last_checked`，没有凭据。`id` 是其余工具的入参。

### webshell_register

参数：`url`（必填，绝对 http(s) 地址）；`shell_type`（php/jsp/aspx，默认 php）；`protocol`
（`v2` 默认 / `legacy`）；`password`（legacy 接管：目标上已有壳的连接口令）；`key` + `carrier`
（v2 接管：部署文件占位符里的密钥与载体）；`name`、`target`、`note`；`node_id`（执行视角
节点，缺省用扩展配置的节点，再缺省由平台决定）。

不给连接材料即生成新 v2 壳：平台铸新钥与随机载体，返回部署文件（`filename`/`payload`/`sha256`
与投放提示）。文件内容含密钥，只出现这一次；用自己的文件工具投放到目标后，用 `webshell_exec`
或 `webshell_info` 确认应答。给材料即接管已有壳。新壳绑定执行节点。

返回：`id/protocol/status`；生成壳时另有 `filename/payload/sha256/payload_note`。

### webshell_exec

参数：`id`（必填）、`command`（必填；POSIX shell 语法，Windows 目标用 cmd 语法）、`proxy`
（可选上游代理，如 `socks5://127.0.0.1:1080`）。返回 `{"id","output"}`，输出 64 KiB 截断。
命令与输出属于证据链，随操作回写台账。

### webshell_files

参数：`id` 与 `op`、`path` 必填；`op` 取 `list/read/write/delete/rename/mkdir/chmod`。
`read` 可带 `offset/length`（默认 256 KiB，上限 512 KiB）；`write` 带 `offset/start/data`
（单块 ≤256 KiB；`start` 配 `offset 0` 先截断，之后按 `offset` 续写）；`delete` 可带
`recursive`；`rename` 带 `target`；`chmod` 带 `mode`（3-4 位八进制）。`proxy` 可选。
仅 v2 壳支持。

返回按操作而定：`list` → `files`（每项 name/type/size/modified/mode）；`read` →
`path/offset/size/eof` 加 `data`（可打印文本）或 `data_base64` 加 `binary: true`；`write` →
`written`。

### webshell_info

参数：`id`、`proxy`。返回 `{"id","info"}`：OS、SAPI、PHP 版本、脚本路径与目录、document_root、
user_ini、auto_prepend_file、open_basedir、disable_functions、server、user、cwd、tmp。
仅 v2 PHP 壳实现；JSP/ASPX 与 legacy 壳不支持。`disable_functions` 与 `open_basedir` 决定
之后还能做什么：命令函数全禁时 `exec` 会失败（壳仍可用于文件读写），文件函数被禁或
`open_basedir` 限定路径时文件管理受限——这些按壳实际回报评估，不猜。

### webshell_remove

参数：`id`、`proxy`。仅 v2：请求壳自删除（删自身文件与密钥旁路），随后独立探测复核，
`removed` 以复核为准——404/410 或响应中不再有协议回执才算消失；403、5xx、传输错误属于
不确定，不算删除。返回 `{"id","removed","verify","delete_output"}`。legacy 壳无法自删除，
需在目标上人工删除。

错误分级：到不了壳（没有这个 id、控制面不可达、没有会话身份）是工具错误，直接失败；壳自己
返回的失败（HTTP 4xx/5xx、解密失败）作为 `error` 字段随部分结果返回，操作做到哪一步就报哪
一步。每次操作之后把观察回写 `/outcome`——只回执 output、存活与删除结论，不回执文件分块；
回执失败不吞操作结果。

与壳的单次交换限时 20 秒，到控制面的请求限时 60 秒。底层 HTTP 客户端不跟随重定向、忽略
TLS 校验、响应体上限 2 MiB，可按次指定上游代理。

## 扩展装配

`extension/` 按 harness 的扩展契约装配工具：`New(Config)` 之后在 `Load(scope)` 里把工具
加入作用域。配置只有一节：

```go
type Config struct {
    // NodeID 是本节点身份：模型登记的壳绑定到它，操作台之后能从同一视角运行该壳。
    // 留空把绑定交给平台。
    NodeID string
}
```

引擎 cyber-harness 在装配扩展时以默认节点 ID 调用 `New`；外壳不装配扩展，它直接 import
`webshell/` 库。`extension.Config` 与 `tools.Config` 镜像，产品装配只需 import 一个包。

## 验收与已知限制

在本仓根目录验证：

```sh
go build ./...
go test ./...
```

`tools` 与 `webshell` 的单测覆盖：会话身份门、台账读取、执行与回执、登记（生成与接管）、
错误分级、协议往返与时间戳/重放、密钥封存、输出截断、断点续传计划、内存马选型与 URL 推导。
运行时端到端按条件执行：PHP 系列需要 PATH 里有 `php`；JSP 文件管理需要环境变量
`JINGWEI_JSP_E2E_CONTAINER` 与 `JINGWEI_JSP_E2E_URL` 指向真实 Tomcat；`-short` 跳过全部
运行时测试；装有 `yara` 或 `clamscan` 的机器会对生成的载荷加扫自检。缺条件时相应测试跳过，
不失败。外壳侧的验收（台账、API 错误语义、节点执行器、控制台）见
[4zrcin 的 WebShell 文档](https://github.com/c1ayooo/4zrcin/blob/main/docs/webshell.md)。

已知限制：

- `info`、文件管理与自删除只有 v2 壳支持；legacy 只能执行命令与判活，删除靠人工。
- 命令输出 64 KiB 封顶、文件写单块 256 KiB：壳是控制通道，不是批量通道；大文件读取按分块
  循环，二进制写以 base64 随 `data` 传递。
- 底层 HTTP 客户端忽略 TLS 校验、不跟随重定向：目标是自架或内网服务，这是当前设计。
- v2 的 ±300 秒时间窗口依赖两端时钟大致同步；重放缓存是壳进程生命周期内的内存态。
- v2 的 `info` 对旧载荷返回 404（未实现），需要重新投放最新 v2 PHP 载荷才有。
- 平台重启丢在途节点操作（调用方看到超时，操作可能已执行）；这属于外壳的指令通道，本仓的
  词表无法弥补。
