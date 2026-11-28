# AGENTS.md

## 这个仓是什么

4zrcin 的 WebShell 引擎：`webshell/` 是仅标准库的协议库（v2 加密与 legacy 协议、文件管理、
操作词表、凭据封存）；`tools/` 与 `extension/` 是给 harness 的六个 `webshell_*` 工具及其
装配。两个消费者：外壳 4zrcin 直接 import `webshell/`，引擎 cyber-harness 经 `extension/`
装配工具。

## 动手前必读

- [docs/webshell.md](docs/webshell.md) 记录能力范围、协议、指令通道契约与工具行为；
  行为改动与它同笔更新。
- `go.mod` 用 `replace` 指向同级检出的 `../cyber-harness`：兄弟检出缺失时 `tools/` 与
  `extension/` 编不过，`webshell/` 不受影响。

## 硬规则

- 契约只增不改：`Op`/`Result`/`Credential`/`ShellPayload` 的 JSON 形状是节点指令通道和工具
  输出的公共契约。
- 连接材料（明文密钥、口令）不进日志、不进错误文案、不进返回给模型的内容；`ShellPayload`
  的秘密字段保持 `json:"-"`。
- v2 密钥只存在于部署文件，不随请求发送；认证/解密/重放失败一律返回 404，不引入可区分的
  错误响应。
- 导出面是两个仓共用的积木：改导出之前先查两边调用方。
- 验证：`go build ./... && go test ./...`。

## 取向

照上游 [cyber-harness 的 AGENTS.md](https://github.com/chainreactors/cyber-harness/blob/master/AGENTS.md)：
宁删不加抽象。

## 交付纪律

- 提交信息用英文，一个主题一笔；提交后工作树干净。
- 文档只写当前实现，用现在时。
