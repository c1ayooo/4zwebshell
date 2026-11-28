# 4zwebshell

4zrcin 的 WebShell 引擎：一个 Go module，内含受管 webshell 的协议库与 harness 工具。模型经
`webshell_*` 工具登记壳、执行操作、管理文件；操作永远在承载运行的节点上执行，目标看到的是
节点的出口地址；连接材料只在执行体内存里短暂存在，台账与封存凭据留在控制面。

## 在 4zrcin 里的位置

- 外壳 [4zrcin](https://github.com/c1ayooo/4zrcin#仓库地图) 只 import `webshell/`：台账、
  API、节点指令通道与本机 CLI 都建立在它的 `Op/Result/Run` 词表和 `Sealer` 封存上。
- 引擎 cyber-harness（同见 [4zrcin 仓库地图](https://github.com/c1ayooo/4zrcin#仓库地图)）
  经 `extension/` 装配 `tools/` 的六个类型化工具，模型在执行回合里调用。

## 目录结构

```text
webshell/    协议库，仅标准库：v2 加密与 legacy 协议客户端、文件管理、内存马代码、
             操作词表（Op/Run/Validate）、凭据封存（Sealer）
tools/       六个 harness 类型化工具：webshell_list / register / exec / files / info / remove
extension/   按 harness 扩展契约装配上面的工具（配置只有一节 NodeID）
```

## 构建与测试

`tools/` 与 `extension/` 依赖 harness fork，`go.mod` 用 `replace` 指向同级检出的
`../cyber-harness`，构建前它必须存在；`webshell/` 只用标准库，不受影响。

```sh
go build ./...
go test ./...
```

运行时端到端测试按条件跳过：PHP 系列需要 PATH 里有 `php`；JSP 文件管理需要环境变量
`JINGWEI_JSP_E2E_CONTAINER` 与 `JINGWEI_JSP_E2E_URL` 指向一个真实 Tomcat；`-short` 跳过
全部运行时测试。

## 文档

- [docs/webshell.md](docs/webshell.md) — 能力范围、协议、指令通道、工具契约、扩展装配与已知限制
- [AGENTS.md](AGENTS.md) — 给编码 agent 的硬规则

## 许可

本仓不带 LICENSE 文件，随 4zrcin 以 AGPL-3.0 发布。
