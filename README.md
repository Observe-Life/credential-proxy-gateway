# 凭证统一代理网关（credential-proxy-gateway）

自托管的凭证代理：把"几百个外部服务的密钥与调用"收进一个网关，对智能体只暴露**一个 MCP 服务器**。密钥永不为智能体所见；智能体只需要知道**服务商叫什么名字**。

由单机版 SSH 连接器演进而来（保留主机、PTY、SFTP 与审计底座），长出了第二层——凭据统一代理网关。

## 设计原则（本项目最高指导）

1. **密钥不进模型上下文。** 一切文档、代码与评审以此条为最高指导。只对安全边界做硬性管理，调用注意事项只提醒、不强制，让智能体在不触边界时灵活调用。
2. **一张卡片 = 一个服务。新增服务 = 加一张卡，不改代码。**
3. **三级渐进式披露，极致收敛上下文注入。** 常驻上下文只有一份服务商名单；要用哪家，顺名字查说明书；填错了，报错自动把说明书贴回来。上下文占用与服务商数量、工具复杂度解耦。
4. **名字就是钥匙。** 用户按自己的语言起名（中文、中英混排均可），智能体在名单上看到什么就填什么。内部编号与主机哈希只活在机器层（数据库主键、落盘文件名、审计、路由），智能体不需要记、不需要填。
5. **报错不吞、必须可自纠。** 业务错误一律走 MCP 工具结果 `isError` 通道；JSON-RPC error 通道不承诺任何内容送达模型。
6. **集约优先。** 单容器、单进程、SQLite 单文件库；构建一律 GitHub Actions 云构建，不在本机留工具链。

## 当前工具面（main 分支，已部署）

常驻挂号**恰好 8 项**，申报极简（服务商名单动态注入在工具说明里，每次现读数据库）：

| 工具 | 干什么 |
| --- | --- |
| `gateway_list_cards` | 取服务商名单（第一级披露本体）。改卡立即生效，无需重启或重连 |
| `card_guide` | 查一张卡的完整说明书（第二级披露）；`card="ssh"/"sftp"/"session"` 返回三族工具手册 |
| `gateway_request` | 按卡发通用 HTTP 请求（方法/网址/头/体由智能体决定，网关注入凭据、回显抹密） |
| `gateway_run` | 按卡跑本地命令（凭据注为环境变量；输出超 64 KiB 落盘 `runs/` 回显路径） |
| `gateway_call_mcp` | 按 MCP 协议调用卡登记的远程服务（先握手再调指定 tool） |
| `gateway_invoke` | **统一执行入口**：远程操作族 23 项全部收在这里 |
| `gateway_register_card` | 登记/修改服务卡（需临时管理开关；人在网页改不需要） |
| `gateway_remove_card` | 删除服务卡（同上；**当前请填内部编号，见已知限制**） |

远程操作族 23 项（`host_*` 6、`exec`、`session_*` 9、`sftp_*` 7）**不在工具清单挂号**：先 `card_guide` 拿族手册，再 `gateway_invoke{tool, params}` 执行；按旧工具名直调会被拒绝，回执自动附手册全文。

已接入面以 `gateway_list_cards` 现读为准（当前：11 张服务卡 + 3 台主机）。构建完成经 Server酱 通知，地址只存 Actions Secret。

## 三级渐进式披露

- **第一级（常驻注入）**：8 项挂号 + 服务商名单。每行 `名称｜一行用途`；名称 ≤40 显示列、用途 ≤60 列（超限**注册即拒**，显示端不截断）。200 卡满载实测：工具集合与形状不变，只有名单行数增长（行硬上限 102 列）。
- **第二级（按需）**：`card_guide(名称)` 返回库内原文——允许地址、注入方式、凭据字段名（只报字段名永不报值）、常用端点、注意事项、代理去向回显。
- **第三级（兜底）**：一切失败回执三段式：`[错误码] 原错误文案` + 该卡/该工具/该族说明书 + 当前名单与能力键。不用二次查询即可改正重试。

### 名称闸（卡片名与主机标签同一套）

- 全库唯一，**查重与查询共用同一归一化**（剥首尾空白 + 全角 ASCII 区折半）：`A(百)` 与 `A（百）` 注册即判重，报错点名撞车对象；
- 字符：汉字/字母/数字/内部空格/常用标点可；拒引号、反斜杠、斜杠、竖线（名单分隔符）、控制符、零宽/双向/行分隔等不可见字符（防"注册放行、查询永不可达"死卡）；
- 互撞消除：新名=别卡编号、新编号=别卡名，双向拒注；
- 保留键：不得与能力键 `ssh`/`sftp`/`session` 撞名。

### 错误通道契约

- 业务错（上游非 2xx、假卡/假主机、白名单拒、库锁、参数不合法、旧名直调……）一律 `result + isError:true`，正文首行 `[错误码]`（如 `[card_not_found]`、`[host_key_mismatch]`），供接入方按码分支；
- 仅"请求帧非合法 tools/call 载荷、未知 method"等协议错走 JSON-RPC error——部分主流客户端会把 JSON-RPC error 原文替换成模板丢弃，业务信息在其上无法送达（MCP 规范同样建议执行错误走 isError）。

## 服务卡片字段

| 字段 | 性质 | 说明 |
| --- | --- | --- |
| 名称 | **钥匙** | 智能体侧唯一寻址词；中文可；归一后全库唯一 |
| 标识 | 内部 | 主键，仅字母数字 `-` `_`；调用时可被名称替代（按编号仍可兜底命中，不宣传） |
| 服务方网址 | **机制** | **只填一个**：完整网址或主机名/通配（`*.example.com` 只匹配一层）。既是调用入口也是凭据边界。留空 = 定位"只给智能体看说明"的登记卡，`gateway_request` 对其拒绝属设计 |
| 一行用途 | 建议 | ≤60 列，进名单行，第一级里对这家的全部描述 |
| 凭据 | **机制** | 键值对（可多字段，如 AppKey+Secret）；只注入外发请求，读取路径永不返回值 |
| 注入方式 | **机制** | `bearer` / `header`（配头名）/ `basic` / `query:<参数名>` / `none` |
| 常用端点 / 注意事项 | 建议 | 提醒不构成限制；改后下次调用即生效 |

两条入参纪律（踩过坑写下）：凡承载结构的字段必须声明类型，无类型字段会在调用方构造参数时退化成字符串、首次调用必失败；**可变信息只放调用返回，不写进工具说明书**（说明书是握手常量，返回才现读数据库）。

## 安全边界（唯一硬性范围）

- 目标主机必须在卡片允许地址内，否则拒绝；
- 跳转不禁、最多 5 跳：跳清单内继续带凭据，跳清单外不带；仍只允许 http/https；
- 智能体不得自带凭据明文、不得自带改道头（`Host`/`Forwarded`/`X-Forwarded-*`）；
- 响应与命令输出里的凭据一律抹掉，含 base64 与百分号编码形态；
- 上下文保护（不静默丢弃）：`gateway_request` 上限 512 KiB；`sftp_list` 默认 200 条、`max_entries` 上限 2000、返回 `total`/`truncated`（截断时换更窄路径或 `exec` 过滤，不要重复整目录拉取）；`gateway_run` 大输出落盘。

**覆盖**：任意 HTTP/HTTPS、远程 MCP、本地命令、SSH 全套。**不覆盖**：复杂签名、中途人机交互、非 HTTP——走 `gateway_run` 兜底。不做"每服务一套工具"，也不做按服务写死的万能适配器（机制只留卡片四要素，语义交给提醒文本）。

## 接入方式（智能体客户端）

网桥 `backend` 内端点 `http://credential-proxy-gateway:7600/mcp`，**端口不发布到宿主机**。Streamable HTTP 客户端直接挂：

```json
{ "mcpServers": { "credential-proxy-gateway": { "type": "http", "url": "http://credential-proxy-gateway:7600/mcp" } } }
```

- 接入容器：`docker network connect backend 你的容器名`；容器内别用 `127.0.0.1:7600`（那是它自己）；
- **客户端必须发送被允许的 `Host` 头**（`SSH_CONNECTOR_ALLOWED_HOSTS` 追加到库自带回环白名单之后；该变量一绳两用：出站 SSH 名单 + MCP 入站 Host 白名单）。缺失即 initialize 403 `Host header is not allowed`（DNS 重绑定防护，重建容器漏配本容器名会整站 403）；
- 接口不做调用方鉴权是**设计目标**：接桥即信任，凭据保护靠加密、脱敏与审计。只接信任容器。

推荐回路：`gateway_list_cards` 选一家 → `card_guide(名字)` 拿说明书 → 动手 → 失败照回执改，直接重试。注意事项只是提醒，网关只在违反安全边界时拒绝。

## 部署

镜像 `ghcr.io/observe-life/credential-proxy-gateway`：`push main` 或 tag `v*` 由 `container.yml` 云构建（`latest` + `sha-<7位>`）；`workflow_dispatch` 可对任意 ref 手动出图（影子测试不必先合并）。生产按短哈希标签部署，回滚=改 compose 一行+`up -d`。

生产拓扑（fnOS）：

```text
/vol1/docker/credential-proxy-gateway/
├── compose.yml          # 改前先备份
├── data/                # vault.db、runtime-key、audit/、runs/、github/（→ /app/data）
└── bootstrap/           # import.json（一次性导入后删）、vault-internal-auth（服务间密钥）
```

关键环境变量：

| 变量 | 作用 |
| --- | --- |
| `SSH_CONNECTOR_BIND_ADDRESS=0.0.0.0` | 容器内监听（默认回环） |
| `SSH_CONNECTOR_ALLOWED_HOSTS` | 见上（必须含本容器名） |
| `CREDENTIAL_VAULT_GATEWAY_AUTH_FILE=/run/secrets/vault-internal-auth` | 与登录网关 `INTERNAL_AUTH_TOKEN_FILE` 同一份，绝不入库 |
| `CREDENTIAL_VAULT_IMPORT_FILE` | 启动时一次性导入卡片 JSON 数组，加密写入后删除源文件 |
| `HTTP(S)_PROXY` / `NO_PROXY` | 出站代理与免代理清单，**与卡片地址一起维护**（卡片元数据回显 `proxy_configured`/`bypass_matched`） |
| `GITHUB_MAX_CONCURRENCY` | GitHub 命令并发（默认 4，1~64） |
| `SSH_CONNECTOR_MCP_IDLE_TIMEOUT_MINUTES` | MCP 会话空闲回收（默认 120，5~1440；非法值拒绝启动，会话过期回 404 触发重握手） |

数据卷整体备份三件套缺一不可：`vault.db`、`runtime-key`、`audit/`。重启自动解锁（可选）：主密码放仅己可读 env 文件并启用 `--master-password-env`（填错启动即退 `[vault_bad_password]`；不打算自动解锁就不要启用）。管理网页经统一登录反代访问。GitHub 命令持久目录 `/app/data/github`，`gh`/`git` 完整能力、无业务白名单，输出遮蔽已知令牌。

参考：通用网桥起法（仓库 `deploy/docker-compose.yml` 同源）：

```bash
docker run -d --name credential-proxy-gateway --restart unless-stopped \
  --network backend \
  -e SSH_CONNECTOR_BIND_ADDRESS=0.0.0.0 \
  -e SSH_CONNECTOR_ALLOWED_HOSTS=credential-proxy-gateway \
  -v credential-proxy-gateway-data:/app/data \
  ghcr.io/observe-life/credential-proxy-gateway:latest
```

## 管理网页（人工路径）

经统一登录：初始化/解锁保险箱、开/关 **30 分钟临时管理开关**（只约束智能体写入；网页编辑卡片不需要开关）、主机与卡片维护、查看明文凭据（**只有这条路**）、实时会话与审计。收权仅两条路径：到期或容器内显式调用：

```bash
curl -X POST http://127.0.0.1:7600/vault/lock-management
```

未登录的只读请求不会改动授权状态（会话过期或探测不该关掉人正开着的开关）。

## 安全模型

```text
人工网页（统一登录）── 写入凭据、开授权 ─┐
                                        ├─ 保险箱(AES-256-GCM) ─ SSH / 上游服务
智能体 MCP 工具 ── 只引用卡片名称 ──────┘
凭据只写不可读；运行解密钥匙 /app/data/runtime-key(600) 随数据卷迁移
主机密钥 TOFU，不匹配即拒绝；命令优先 argv 防注入
```

容器重启后无需再输主密码即可用 SSH；只有管理凭据或看明文才要主密码。能同时读数据卷与宿主机 Docker 权限的人可同时拿到密文库和运行钥匙——运行钥匙为降低日常人工成本，不抵御宿主机管理员级攻击。MCP 首次操作设备或断线时网关内部自动重连，调用方保持请求等待，失败返回脱敏错误。

## 远程操作载荷（经 `gateway_invoke`，字段放进 `params`）

`host_id` 可填主机标签（名单所见名）或 16 位哈希，标签优先。族手册：`card_guide("ssh"/"sftp"/"session")`。

**主机参数**（host_add/host_update 同形）：必填 `alias`、`host`、`user`、`auth`；可选 `port`（默认 22）、`jump_hosts`（每跳独立 auth 对象）、`env`、`become_root`。认证标签对象：

```json
{ "type": "password", "password": "..." }
{ "type": "private_key", "key_pem": "-----BEGIN OPENSSH PRIVATE KEY-----\n...", "passphrase": "可选" }
{ "type": "keyboard_interactive", "answers": ["答一", "答二"] }
```

`become_root`（`{"enabled":true,"command":"su -","password":"...","prompt_timeout_ms":5000}`）配合 `session_open_root` 走"普通用户登录后 su"；root 密码存加密库，调用不再传。每台设备可存 `notes`（远端 shell 类型、编码、高风险提示），`host_list` 与管理界面可回显；私钥密码永不返回。

**exec 三种载荷（选错直接失败）**：

| 载荷 | 行为 | 适用 |
| --- | --- | --- |
| `argv` | 每参套 POSIX 单引号交远端 shell | Linux/macOS 首选 |
| `raw` | 原样交远端登录 shell，引号调用方负责 | Windows（`cmd.exe`）等非 POSIX |
| `script` | 多行脚本经 SFTP 上传后按文件执行 | 复杂批处理 |

Windows 目标（默认 `cmd.exe`）不要用 `argv`（单引号不被识别，报"不是内部或外部命令"）；中文输出需 PowerShell 显式切 UTF-8，否则 `had_invalid_utf8=true` 乱码：

```json
{ "tool": "exec", "params": { "host_id": "windows-pc", "raw": "powershell -NoProfile -Command \"[Console]::OutputEncoding=[Text.Encoding]::UTF8; hostname\"" } }
```

返回 `stdout/stderr/exit_code/duration_ms/truncated/timed_out/had_invalid_utf8`。交互式 PTY 是 POSIX 专用，Windows 用一次性命令。

**SFTP**：`sftp_get/put` 限 UTF-8 文本；小二进制用 `*_base64`（84MB APK≈112MB base64，别塞参数）；大文件精确字节走路径型（`sftp_upload_file/download_file`，本地路径限 `/tmp` 与网关项目目录）：有界分块流式、`.part` 隐藏文件 + SHA-256 校验后 rename、覆盖先 backup 失败回滚、远端读 8 路顺序提交并发；`chunk_size_bytes` 默认 256 KiB（64 KiB~8 MiB）；`overwrite` 默认 false，`create_parent_dirs`/`verify_sha256` 默认 true；校验需远端 `sha256sum`/`shasum`；结果返回 `bytes/sha256/verified`。

## 审计与留痕

按天滚动 `audit/audit-YYYY-MM-DD.jsonl`（面板每页 10 条，最新在前）。动作分组：设备与连接（`host_*`）、命令与终端（`exec`、`pty_*`）、文件传输（`sftp_*`）、服务调用（`gateway_request/run/call_mcp` 成功失败成对）、卡片增删与注册、管理授权开关（`management_grant_open/close`）、人工明文查看（`card_credential_reveal`）。三条约束：**失败越界也留痕**；**不落密钥**（文本先按卡片凭据三形态抹除再截 240 字符）；**只记够复盘的信息**（终端输入记字节数不记内容，卡片记编号与注入方式不记值）。历史日志可能见已退役的 `credential_*` 动作记录，不影响当前行为。

## 开发与发布

- **一切构建走 GitHub Actions**（本机禁装 Rust）：`test.yml` = cargo 单测（`--locked`；命令切分、三形态脱敏、注入方式、通配一层、跳转拒绝、卡片校验、UTF-8 边界、显示宽度表、名称闸、导流句、错误通道契约）+ Python 集成（`tests/ci_run.sh` 起真服务打全行为面；手册逐字基线 `tests/ssh_descriptions_baseline.json`）。分支推送即跑；
- 集成测试无害化：临时卡/临时主机测完必删；
- 提交规范 `feat:/fix:/test:/docs:`；行为改动同批带"实现未改时会变红"的用例；
- 权威规格：`docs/凭证网关MCP三级渐进披露整改设计.md`（v2 根案，含历次修订记录）；
- 深测补充：`tests/smoke_http_mcp.py`（握手与工具面冒烟）、`tests/real_e2e.py`（需一台 root 测试机，自建临时用户与两个隔离高端口 sshd：四认证、跳板成败、密钥不匹配、双向大文件、覆盖与清理、明文人工边界，结束自动删除）。

## 已知限制（诚实清单）

- **按名称删除服务卡有缺陷（修复在途）**：`gateway_remove_card` 目前只认内部编号，按名称删除会返回成功但实际未删。删卡请填编号并用 `gateway_list_cards` 复核。其余"按名"路径（三入口调用、`card_guide`、主机标签）不受影响；
- 名称归一化是 std 近似（首尾空白 + 全角 ASCII 区折半），不做完整 Unicode 兼容分解（带圈数字等不归一）；对中英混排服务名足够，极端花式名按不同键处理（报错附名单自纠）；
- 升级前挂载的客户端若缓存了旧的 29 项工具表，需重连刷新；刷新前调旧名会得到"已退役+手册"指路回执，不会静默出错；
- MCP 工具名与参数字段名必须 ASCII（各模型 API 硬约束）——"名字当钥匙"作用于参数值，门牌保持英文；
- 接口无调用方鉴权（设计取舍，靠网桥名单与审计事后追责）；管理开关窗口内不可提前收回（仅到期或显式锁定）；主密码不可修改（遗忘=重置保险箱，程序不保存主密码）；
- 免代理清单不维护好时，有凭据的明文 http 卡片会经代理明文转发（元数据如实回显，代码不拦不猜）；
- `tools` 字段遇坏形状退化为空（可用性优先，提醒静默消失需人工补回）；主机密钥 TOFU、不可预置 known_hosts；跳转"清单外不带凭据"缺真实重定向靶标的端到端实测；响应截断只约束交模型的体积，进程内存仍先吃完整响应；崩溃可能遗留隐藏 `.part`/`.backup`（普通错误自动清理，不会发布半个文件）。

## 配置（数据目录可选 `config.toml`）

| 字段 | 默认 | 含义 |
| --- | ---: | --- |
| `web_port` | `7600` | Web 与 MCP HTTP 端口 |
| `mcp_port` | `7601` | 预留独立 MCP 端口（本部署管理面在 7601） |
| `exec_timeout_ms` | `120000` | 一次性命令超时 |
| `exec_output_cap_bytes` | `1048576` | 单流输出上限 |
| `pty_idle_ttl_secs` | `1800` | 空闲 PTY 回收（0 禁用） |
| `keepalive_secs` | `30` | SSH keepalive 间隔 |
| `max_channels_per_host` | `8` | 每主机最大并发 exec 通道 |

## 本仓库相对上游的改动

**容器化（不改语义）**：监听地址与 MCP Host 白名单可配（默认全保守，显式才放开——上游强绑回环且 MCP 库只收 `localhost/127.0.0.1/::1`，容器名访问会 403）；两阶段镜像构建（`rust:1.89` → `debian:bookworm-slim`，uid 10001 非 root）；已终止会话返回 404 触发标准客户端重握手（上游 500 会永久卡住）；空闲回收可配。

**网关层（新增能力）**：服务卡片与三条执行路径（HTTP/MCP/本地命令共用同一套地址校验、注入与脱敏）；安全边界硬化；三形态编码脱敏与响应上限；旧服务注册面与 `credential_*` 工具已退役（只剩卡片一种登记方式）；审计扩面含失败与越界；运行钥匙与主密码分离；统一登录对接的管理网页。

**三级渐进披露整改（当前形态）**：23 项远程操作退出常驻清单、收进 `gateway_invoke`（旧名直调=拒绝+附手册）；名单/手册/两段式回执三级体系；名称成为模型侧唯一钥匙（注册闸+归一化+双向互撞拒注+标签寻主机）；业务错误全量 `isError` 通道（错误码进正文首行）；`params` 申报对象形（兼容按申报预检的客户端）；显示宽度按列计（全角=2 列，`unicode-width`）。

参考实现对照（代码级）：`mvplab-ai/agent-vault`（`auth_style`、编码形态脱敏、响应上限、拒绝改道头）、`AliProgrammin/agentic-vault`（按值长度从长到短替换）。

## License

MIT
