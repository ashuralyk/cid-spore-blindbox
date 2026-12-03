# CID 官方案例：Spore 盲盒（实现方案）

> 本文记录初版设计。当前库存参数、最低成交价、状态补资交易和部署要求见 [README](../README.md#how-process-locks-inventory-and-collects-payment)。
>
> 视角：一名独立 Dapp 开发者，站在 CID 框架协议之上做自己的应用。
> 不改 CID lock，不改官方 keyless 后端的协议行为，只写自己的 Process、Intention 构造和 Dapp。
> 本文是案例文档的骨架，不是合约或前端代码，也不包含部署步骤里的私钥或链上操作指令。
>
> 核实基线（只读，截至 2026-12-01）：
> - 合约仓库 `ashuralyk/ckb-common-intention-dispatcher` 的 `main` 为 `b2d01e0`（testnet 合约 pin / v0.1.4）。未合并的 [PR #20](https://github.com/ashuralyk/ckb-common-intention-dispatcher/pull/20) **不算已上线**，下文不以它的 CLI 改动为准。
> - 后端仓库 `ashuralyk/ckb-cid-backend-server` 的 `main` 为 `c13d0de`。[PR #16](https://github.com/ashuralyk/ckb-cid-backend-server/pull/16) 已于 2026-11-23 合并进 `main`，内容是退款构造失败时的诊断限频与重试测试，**不改变**「只有 filter reason 4–7 才能自动退款、常规 assemble 失败会记日志并可重试」这条规则。写案例时不要把「未合并的 #16」当成前提；它现在已经在后端 main 上，但案例不依赖它的新增日志行为。
> - Spore 规则以 [docs.spore.pro](https://docs.spore.pro) 与 [Nervos Spore 文档](https://docs.nervos.org/docs/ecosystem-scripts/spore-protocol) 为准。

## 已定决策（2026-12-01，Lucas）

- 盒子已经不 live 时，第一版**不自动退款**。`Process.assemble` 失败会记日志并可重试。未花费的 Intention 继续锁定，用户等到 `TIMEOUT_BLOCKS = 10800` 后走 TimeoutBurn 自己授权取回。不为「不 live」接 filter reason 4–7，也不为此给 `Process.filter` 加 HostQuery。
- 货款打到本 Process 政策里写死的金库 lock。状态 cell 只出矿工费，不把货款并进状态容量。
- 第一版是指定 OutPoint 的定点开箱，不是随机盲抽。

---

## 1. 先把话说清楚：这是定点开箱，不是随机盲抽

用户的当前设计是：创建 Intention 时，把目标盲盒所在的 OutPoint 写进 payload。Dapp 按这个 OutPoint 去索引，Process 在同一笔 digest 交易里花掉那个盒子，把对应的 Spore 交给受益人。

这更接近「我指定开哪一个盒子」，而不是「付钱之后由后端或 Dapp 当场抽一张」。

官方案例必须按这个事实来写，不要在教程里示范：

- 后端或 Dapp 在组交易时再决定开哪一个；
- 用可被操纵的链下随机数决定内容或结果；
- 收款之后另发一笔交易去 mint，而不把「付钱」和「开出盒子」绑在同一笔 digest 里。

如果以后要做真正的随机盲抽，需要单独写清随机性从哪来、谁不能篡改，那是下一版的题目，不是这一版。

---

## 2. 这个案例要向读者展示什么

CID 本身只做一件事：把用户的承诺（一笔纯 CKB，或标准 16 字节 amount、`data1` 引用的官方 xUDT）锁在 CID lock 下，等 Process 来消化，或在不合规时按规则退回，或在超时后由用户自己取回。

盲盒案例要展示的是：

1. 用户先锁一笔付款，声明「打开这个已存在的盒子，并把里面的 Spore 给我（或给我指定的受益人）」；
2. 之后执行不再需要用户签名；
3. 官方 keyless 后端始终不碰私钥，只扫描、调用 Process 的 SSRI、提交 Process 返回的完整交易；
4. 「付钱」和「开箱」发生在同一笔 digest 交易里：Process 花费盲盒 cell，把该 Spore 转给受益人 lock。

它不展示 AMM、做市、抽奖机，也不展示把 Spore 本身锁进 CID lock。

---

## 3. 独立开发者看到的边界

可以把它想成三层。开发者只做第三层，但必须遵守前两层已经写死的规则。

### 3.1 CID lock 已经提供、且开发者不能改的

来源：合约仓库 `README.md`、`protocol/src/lib.rs`（`main` / `b2d01e0`）。

- Intention 的 lock 是 CID，args 为 `process_type_hash[32] || molecule(CidEntry { version, user_lock, payload })`。`payload` 对 CID 来说是不透明字节，意义由 Process 自己定义。
- 资产只认两种：无 type、data 为空、容量至少比 occupied 多 1 shannon 的纯 CKB；以及官方 xUDT（`hash_type=data1`，code hash 为协议里写死的 `XUDT_CODE_HASH`，data 前 16 字节为非零小端 `u128`）。Spore cell 有自己的 type 和内容 data，**不能**作为 Intention 锁进 CID。不支持的资产在花费时会走 CID 的 `ERROR_UNSUPPORTED_TYPE`（29），三条花费路径都会失败。
- 消化只有三条路，由交易形状推断，不是 witness 枚举：
  - **digest_ok**：匹配的 Process 状态 cell（其 TYPE_ID type script hash 等于 Intention 的 `process_type_hash`）同时出现在 inputs 和 outputs。CID 只检查这对，应用规则由 Process lock 执行。用户不必再签名。
  - **digest_incompatible**：没有这对本 Process 对，退款打到 args 里的 User Lock；xUDT 的 type 和数量必须原样，CKB 容量允许在 `MAX_REFUND_FEE`（1_000_000 shannons，即 0.01 CKB）以内的手续费缺口，且交易手续费必须覆盖所有这类缺口。
  - **timeout_burn**：满 `TIMEOUT_BLOCKS = 10800` 个块后，User Lock 出现在 inputs 里，用户自己授权，按精确容量/代币退回。
- CID 不解释 payload，也不实现盲盒规则。选一个过宽的 Process，就等于把执行权交给它。

### 3.2 官方 keyless 后端已经提供、开发者按接口使用的

来源：后端 `README.md`、`docs/runbook.md`、`docs/ssri-backend-interface.md`（后端 `main` / `c13d0de`，合约接口文档以合约 `main` 为准）。

- 按配置的 CID code Type ID 扫描活着的 Intention，用 `cid-intention-filter` 做路由（所有权只由 Sequencer 判断），再按 Process 分桶。
- 调用该 Process 代码 cell 里的 ELF：`Process.filter` → `Process.batch` → `Process.assemble`。提交 assemble 返回的完整 molecule 交易，**不改结构、不补 witness、不签名**。
- 只有 filter reason **4–7** 才会走自动退款（打到 User Lock）。reason 0 进入组批；reason 1 只记录日志，cell 继续活着；保留码 2、3、未知码、响应畸形或条数对不上，会推迟整个 Process 桶。缺少 `Process.filter` 同样推迟。
- assemble 失败：一般是换一个合法子集再试，被排除的 Intention 仍活着，后端记录组装失败并可重试。**不会因为 assemble 失败就自动退款。** 对已审计的 v0.1.4 示例 ELF，exit 37（手续费把头寸打穿）会暂停该 state 的组批；这个暂停是示例 ELF 的特例，自定义 Process 不会自动享受同一条「exit 37 停摆」规则。exit 41（Process lock args 无效）会隔离该 state/code 对，并暂停它的自动退款。
- 后端允许 Process 在返回的交易里**额外加入**草稿里没有的输入（例如盲盒 cell），但这些输入必须当时是活的，且不能是未被选中的 Intention，也不能是绑定到本次 CID 部署的另一个 Process 状态 cell。示例 Process 自己会拒绝额外资金输入（exit 38）；这是示例的规则，不是后端禁令。
- 登记接口是 `POST/PUT /v1/processes`（以及 GET/DELETE）。无鉴权，默认绑在 loopback（例如 `127.0.0.1:9101`）。登记体需要 Process **状态** cell 的 TYPE_ID args（以及可选的完整 type-script hash）和 Process **代码** cell 的 Type ID。
- 确认深度默认 24 个块。在此之前，被占用的 Process 状态不会再开下一笔。无磁盘业务状态，重启等于重新扫描。

开发者不要假设「官方公共后端会让任何人在公网登记自己的 Process」。注册 API 默认只在 loopback，而且没有钥匙。独立开发者第一版应自己跑一份官方 daemon，在本机登记自己的 Process。若要挂到别人运维的公共实例上，需要对方代为登记。这一点如果官方后面有明确的托管政策，再改文档。

### 3.3 Dapp 开发者必须自己写的

- **自定义 Process**：RISC-V 合约 + SSRI（`Process.batch` / `Process.filter` / `Process.assemble`）+ 链上 Verify。不能复用 `cid_process_example` 当生产逻辑。
- **Intention 构造**：把付款锁进 CID，payload 带受益人 lock 和目标盲盒 OutPoint。官方 `cid-intention-cli` v1（`docs/cid-intention-cli.md`，`main`）只做 CKB Intention，并且把 payload 固定编码成示例 Process 的受益人 Script（`Payload::from_script`），**没有**「写入任意 OutPoint」的官方入口。第一版要自备构造工具，不要把未合并的 PR #20 当成可以用的自定义 payload CLI。
- **库存**：预先铸造 Spore，锁在 Process 能无签名花费的 lock 上，且**不得**锁在 CID lock 下。
- **Dapp 前端/索引**：展示可开的盒子，帮用户选 OutPoint，检查盒子是否还活着，构造并让用户签下 Intention 创建交易，展示执行或失败状态。执行本身交给 keyless 后端。
- **Process 代码与状态的部署**，以及向自己的 daemon 登记。不要改 CID lock 二进制，不要改 `deployment/` 里已有的官方记录当作自己的部署结果。

---

## 4. 推荐的第一版产品形状

第一版做成「预铸造库存的定点转移」，不要做成「digest 当时再 mint」。

原因很具体：

- 用户已经指定了盲盒 OutPoint，盒子在付款前就存在，内容在 Spore 规则下铸造后不可变。这和「打开这个盒子」是对齐的。
- 若在 digest 里当场 mint，内容由 Process 或 Dapp 在组交易时决定，官方案例就会变成「可被执行方挑选结果」的示范。即使用户指定了某个「券」的 OutPoint，教程也要额外解释券和最终 Spore 的对应关系。
- Spore 的 mint 若带 `cluster_id`，还要在同一笔交易里给出 Cluster 的所有权证明（Cluster 出现在 inputs/outputs，或输入里有与 Cluster 相同 lock 的 cell），复杂度和「教 CID」无关的部分都会上去。

所以第一版的一句话是：

> 库存里已经有若干个 Spore（盲盒本身就是这些 Spore）。用户用一笔 CKB Intention 指定其中一个 OutPoint。后端调用本 Process。同一笔 digest 里：花费该 Spore、把它转到受益人 lock、收下付款、重建 Process 状态。

付款建议第一版只用纯 CKB，把 xUDT 付款留到下一刀。不是协议做不到（testnet 上标准 xUDT digest 已有回归证据），而是案例要先把「付款 + 转移 Spore」讲清楚。

---

## 5. Intention 与 payload 布局

### 5.1 Intention cell（走 CID 的部分）

与 v0.1.4 创建要求一致（后端 `docs/runbook.md`）：

| 项 | 第一版要求 |
|----|------------|
| lock | CID，`hash_type=type`，`code_hash` 为当前 CID 代码 cell 的 Type ID script hash |
| type / data | 无 type，data 为空（纯 CKB） |
| 容量 | 至少 occupied + 1 shannon；具体地板由本 Process 自己定，并在 filter / assemble / Verify 里用同一套规则执行 |
| args 前缀 | 本 Process **状态** cell 的 TYPE_ID type script hash（`process_type_hash`） |
| `CidEntry.version` | 0 |
| `user_lock` | 付款人 / 退款目的地。后端退款构造支持的 User Lock `hash_type` 为 `data`、`type`、`data1`（`data2` 会被退款路径拒绝） |
| `payload` | 见下，CID 不解释 |

### 5.2 payload（本 Process 解释的部分）

建议做成一张固定的 molecule 表，而不是自由文本。字段只需两样：

| 字段 | 含义 |
|------|------|
| 受益人 Script | Spore 要转到的 lock（可以等于 `user_lock`，也可以是另一个地址） |
| 目标 OutPoint | `tx_hash`（32 字节）+ `index`，指向库存里那个还活着的盲盒 cell |

编码细节（字段顺序、是否再包一层版本号）由本 Process 自己定，但必须：

- 在 filter、assemble、链上 Verify 里用同一套解码；
- 解不出、缺字段、OutPoint 非法，就视为 payload 不合格（见第 8 节的 reason 6）；
- 不要把 Spore 的内容、图片或 cluster 描述塞进 payload，那些已经在盒子 cell 上。

官方 CLI v1 不能直接生成这种 payload，Dapp 要自己组锁 args。构造时仍应让 Intention 的 lock 指向活着的 CID 代码 Type ID，与 CLI 文档里的原则一致。

---

## 6. 盲盒 cell 的 lock 和归属

### 6.1 必须遵守的

- 盲盒 **不能** 锁在 CID lock 下。CID 不认 Spore 这类资产；就算生造进去，花费时也会是 29。
- 后端是 keyless 的，提交的交易不能再要一枚运营方私钥去解盲盒。因此盲盒的 lock 必须能在这笔 digest 里、在没有 secp 签名的情况下被花费。
- 盲盒应是已经铸造好的 Spore：`type.hash_type = data1`，`type.code_hash = SPORE_TYPE_DATA_HASH`，`type.args = SPORE_ID`，data 为 content-type / content / 可选 cluster_id。转移时，按 Spore 文档：输入里要有这个 Spore，输出里还要有同一个 Spore ID，**type 与 data 保持不变，只改 lock**。同一笔交易里，同一个 Spore 不要同时做 transfer 和 melt。
- 交易的 cell_deps 必须带上 Spore type 脚本的代码依赖。assemble 会按盒子的 code hash 补上当前 testnet 或 mainnet 代码 cell（`dep_type=code`）；draft 里已经有同一个 outpoint 且 `dep_type=code` 时不重复插入。同一个 outpoint 若只是 dep_group，代码仍然加载不到，assemble 仍会补一条 code dep。daemon 静态 `[[cell_deps]]` 可以再带一份，但不再是唯一来源。不要假设官方 testnet 示例配置已经带了 Spore——`examples/cid.testnet.toml` 里目前只有官方 xUDT。

Testnet 上的脚本身份以 [spore-contract VERSIONS.md](https://github.com/sporeprotocol/spore-contract/blob/master/docs/VERSIONS.md) 的 *Current Spore and Cluster deployment* 为准（同一套 0.2.2-beta.2 二进制曾在 2026-11-25 以新的 outpoint 重新部署，code_hash / data hash 不变）。部署前请再核对该页。当前记录为：

| 角色（按文档常见排序，部署前请再对一次官方页面） | code_hash | 代码 outpoint |
|--------------------------------------------------|-----------|----------------|
| Spore type（testnet） | `0x685a60219309029d01310311dba953d67029170ca4848a4ff638e57002130a0d` | `0xe71e3d378ab589685cafb9ea7da6bd42c9b0b770016d32b727a1e4118ac8d680` index 0，`dep_type=code`，`hash_type=data1` |
| Spore type（mainnet） | `0x4a4dce1df3dffff7f8b2cd7dff7303df3b6150c9788cb75dcf6747247132b9f5` | `0x96b198fb5ddbd1eed57ed667068f1f1e55d07907b4c0dbd38675a69ea1b69824` index 0，`dep_type=code`，`hash_type=data1` |
| Cluster type（testnet） | `0x0bbe768b519d8ea7b96d58f1182eb7e6ef96c541fbd9526975077ee09f049058` | `0xe71e3d378ab589685cafb9ea7da6bd42c9b0b770016d32b727a1e4118ac8d680` index 1，`dep_type=code`，`hash_type=data1` |

第一版不依赖 Cluster。部署或组交易前，用上述页面再核对一次，不要只抄本文。

### 6.2 推荐的库存 lock（自定义 Process 必须配合）

不要用 always-success：谁都可以把库存提走。

推荐：盲盒锁在 **本 Process 合约** 下，但使用与 Process **状态 cell 不同** 的 lock args（不同的 `instance_salt`）。这样：

- 状态 cell 仍是自己的 1 入 1 出 lock 组，TYPE_ID 连续性保持清晰；
- 每个（或每一组）库存盒子是另一个 Process lock 组；花费盒子时，这个组在输出侧不再出现 Process lock，看起来像「烧了库存 lock」，Verify 必须 **仅在** 同一笔交易里存在对应的状态 cell Transfer、且这些输入确实是本库存的 Spore、输出是同一 Spore ID 转到本 Intention 受益人时，才允许这种花费。

如果把盒子和状态 cell 锁成 **完全相同** 的 lock 脚本，CKB 会把它们并进一个 lock 组。示例 Process 要求恰好 1 入 1 出，会直接 `ProcessPairInvalid`（30）。自定义 Process 当然也可以改成「N 个输入（状态 + 若干 Spore）只重建状态」，这是可行的替代，但第一版更建议用不同 salt，避免和状态组缠在一起。

无论哪种，创建库存、把 Spore 锁进该 lock，都是运营方在案例准备阶段自己做的事，不是 CID 后端代做的事。

---

## 7. 为什么必须写自定义 Process

现成的 `cid_process_example` 做的是：把 Intention 里的同一笔 CKB 或 xUDT，原样转到 payload 里的受益人 Script。它会：

- 要求 payload 能解码成一个受益人 Script，否则 filter 给出 reason 6（畸形 digest）；
- 不认识「目标 OutPoint」这种字段；
- 在 Verify 里，受益人输出必须是「和 Intention 相同的 type / data / capacity」。Spore 对它来说是不支持的资产，会走到 `UnsupportedAsset`（34）；
- assemble 只接受「若干 Intention + 一个 Process 状态」这些草稿输入，多出来的输入会 `UnsupportedFundingLock`（38）；
- 链上 Transfer 要求 Process lock 组恰好 1 入 1 出，拒绝 Burn 状态 cell；
- 示例的 CKB 存款地板是 600 CKB（`crates/cid-process-example-policy` 的 `MIN_DEPOSIT_CAPACITY`），这是示例自己的政策，不是 CID 协议的地板。

盲盒要做的事完全不同：付款进金库（或运营方地址），Spore 进受益人，还要多花一个库存输入。所以必须是新的 Process 代码 Type ID、新的状态 cell，不要在原示例代码 Type ID 上原地替换（合约文档明确警告：原地换二进制会把旧状态 cell 永久卡住）。

---

## 8. Process.filter / assemble / verify 各检查什么

SSRI 方法名、filter 线格式、reason 编号是 Process 协议的一部分，自定义 Process 必须遵守同一套线格式，见 `docs/ssri-backend-interface.md` 与 `crates/cid-intention-filter/src/filter.rs`。应用规则由本 Process 自己写。

### 8.1 `Process.batch`

第一版建议固定为 **最小 1、最大 1**。

这样同一笔交易里不会出现两个 Intention 抢同一个 OutPoint，教程也更好讲。返回值仍是 8 字节小端：`batch_min || batch_max`。

### 8.2 `Process.filter`

后端每轮把已经路由到本 Process 的候选 Intention 交给 filter，每批最多 64 个，按请求顺序返回 reason。单格失败不得毁掉整批。

**已经核实、必须写进案例的限制：** 当前执行器 `ProcessExecutor::filter` 明确写了「不使用 host queries，cell 内容就在请求里」。后端 `EmbeddedSsri::filter` 调用时也没有注入 `RpcHostQuery`。因此，**第一版不要指望在 filter 里查询目标 OutPoint 是否还活着**。这不是文档疏忽，是当前接线。

在这个前提下，filter 只根据 Intention 自己的 lock / 容量 / type / data / payload 做业务判断，例如：

| reason | 码 | 本案例建议的用法 |
|--------|----|------------------|
| 接受 | 0 | 付款形态合法，payload 能解码出受益人 Script 和合法 OutPoint，容量达到本 Process 地板 |
| 畸形 cell | 1 | 打包的 CellOutput / 分帧无效。后端只记日志，cell 继续活着，**不会退款** |
| 保留 | 2、3 | 不要使用。后端会推迟整个桶 |
| 不支持的资产 | 4 | 不是纯 CKB（第一版），或 CKB 却带了 data，或容量未超过 occupied |
| 存款低于下限 | 5 | 纯 CKB 低于本 Process 自己的最低容量 |
| 畸形 digest | 6 | payload 解不出受益人 + OutPoint，或 Script 的 hash_type 不是 CKB 认识的 0/1/2/4 |
| 不支持的动作 | 7 | 第一版若没有第二种动作，可不使用；不要用它来表示「盒子已经花掉」，因为 filter 此时看不到链上活细胞 |

**不要把「目标 OutPoint 已 spent」写成第一版的自动退款条件。** 原因见第 10 节。若以后要做，必须先确认后端给 filter 注入了活的 HostQuery，并且接受「凡是不 live 一律退」这种粗规则。

### 8.3 `Process.assemble`

后端草稿里通常只有：本批 Intention 的 outpoint + 当前 Process 状态 outpoint，以及本 tick 的代码依赖。本 Process 要在返回的完整交易里自己补上盲盒输入、付款输出、Spore 转移输出、状态重建、库存输入上的 CoBuild `TransferSpore` witness，以及（draft 里还没有时）Spore 代码 cell。

assemble 里 **可以** 使用 HostQuery（`find_cell_by_out_point` 等，见 SSRI 文档；后端 live 路径会注入 `RpcHostQuery`，单次 10 秒超时）。建议检查：

1. 草稿恰好是 1 个 Intention + 1 个本状态 cell（第一版 batch=1），Intention 的 `process_type_hash` 等于本状态 TYPE_ID，Intention lock 与状态 lock args 里嵌入的 CID 身份一致。
2. 再次做与 filter 相同的业务分类；不一致就失败（这类失败不会自动退款）。
3. 用 payload 里的 OutPoint 查询盲盒：必须仍活着；lock 必须是本 Process 的库存 lock；type / data 必须是合法 Spore（testnet 的 Spore `data1` 身份）；不要接受已经被换成别的东西的 cell。
4. 若查询结果是「不存在 / 已不 live」，assemble **失败**。按现状，后端记录组装失败并可重试，用户的付款继续锁着。
5. 组出的交易形状（第一版）：
   - inputs：Intention、Process 状态、该盲盒 Spore（以及本 Process 明确允许的、不需要签名的费用来源——第一版建议不要再加第三方资金输入）；
   - outputs：重建后的 Process 状态（同一 TYPE_ID、同一 lock，含同一 lock args）、受益人的 Spore（同一 type、同一 data、同一容量、lock 换成 payload 里的受益人）、付款到达约定金库 lock 的 CKB 输出；
   - 矿工费从 Process 状态容量扣除，不要去削 Spore 的容量（转移应保持 Spore 除 lock 以外的字段不变）；若手续费会把状态打到 occupied 以下，assemble 失败；
   - witnesses 与 inputs 等长。Intention 和状态用空 witness；库存输入是一条 `WitnessLayout::SighashAll`，里面只有一个 `TransferSpore`（spore_id、from=库存 lock、to=受益人 lock）。
6. Spore 代码 cell 由 assemble 补进返回交易（已存在同一 outpoint 且 `dep_type=code` 则不重复）。daemon 静态 `[[cell_deps]]` 可选。不要依赖后端事后改交易。

HostQuery 的目录里有找活细胞、找头、indexer `get_cells`，**没有**「查询某 OutPoint 是被哪笔交易花费、输出给了谁」的接口。因此 assemble 能判断盒子在不在，不能在 SSRI 里可靠区分「已经交给该受益人」还是「被别人拿走」。见第 10 节。

### 8.4 链上 Verify（Process lock）

这是安全的最后一道门。后端被绕过、有人手工组交易时，仍要成立。

建议分清两个 lock 组：

**状态 cell 那一组（Transfer，1 入 1 出）**

- 输入输出都是本状态 lock，args 字节一致；
- 两侧都是同一个 TYPE_ID type script hash，且这个 Type ID 不得出现在状态 lock 以外的输出上（按完整 lock 脚本比较，不只看 code hash）；
- 存在恰好一个本 Process 的 CID Intention，且走 digest_ok；
- 付款输出到约定金库，金额与 Intention 的 CKB 容量规则一致（需扣什么、是否允许手续费缺口，要在本 Process 政策里写死，并与 assemble 一致）；
- 目标 Spore 作为输入被花费，对应输出锁到该 Intention payload 的受益人，type / data / capacity 不变；
- 拒绝烧掉状态 cell。

**库存 lock 那一组（盒子离开 Process lock）**

- 仅当同一笔交易里存在上述合法的状态 Transfer 时才允许 Burn；
- 输入必须是本库存 salt 下的 Spore；
- 输出必须把同一 Spore ID 交给本批 Intention 的受益人，而不是任意地址；
- 禁止没有对应付款 Intention、却把库存提走的交易；
- Create 允许：预铸交易要把新 Spore 锁进库存 lock。CKB 只在输入上执行 lock，纯输出不会跑到这一支；若脚本仍被调用且只有输出，也放行。这一步不要求 TYPE_ID，mint 规则由 Spore type 自己检查。Transfer（库存 lock 原样出现在输出）拒绝。

错误码方面：示例 Process 的 30–41 是它自己的编号，自定义 Process 可以沿用相近语义，但案例文档不要把 34、38 等写成「CID lock 的错误码」。CID lock 自己的码在 `protocol/src/lib.rs`（例如 29 是不支持的 Intention 资产类型）。本 Process 的退出码只要稳定、在文档里列清即可。

---

## 9. 和 keyless 后端怎么注册、被扫描、被提交

独立开发者自己的闭环：

1. 部署本 Process **代码** cell（新的 code Type ID）和 **状态** cell（内置 TYPE_ID，lock 指向该 code Type ID，`hash_type=type`，lock args 为 `cid_code_hash[32] || cid_hash_type[1] || instance_salt`，其中 CID 身份要与当前 Intention 使用的 CID Type ID 一致）。状态创建在链上不会自动跑 Process 的 Create 验证，创建工具要在链下把形状检查好。
2. 预铸造少量小内容 Spore，锁到库存 lock。
3. 启动官方 backend daemon（配置指向 testnet 或自有节点；登记 API 绑 loopback）。testnet 官方 CID 身份见 `examples/cid.testnet.toml` 与 `docs/runbook.md`（v0.1.4 pin 为 `b2d01e0`）。那份示例配置是给官方示例 Process 用的，开发者要登记的是自己的 `identity_type_id_args` / `code_type_id_args`。
4. `POST http://127.0.0.1:9101/v1/processes`，体字段与 runbook / `create-process` 产物里的 `registry_post` 一致：状态 TYPE_ID args、代码 Type ID args，可选完整 hash 用于校验。API 无鉴权，只应暴露在 loopback。
5. 用户通过 Dapp 创建 Intention 并上链。后端按 CID Type ID 扫到它，路由到本 `process_type_hash`，因已登记而进入本 worker。
6. filter 接受后，batch=1，assemble 返回完整交易，后端 dry-run 后原样提交。
7. 在确认深度（默认 24 块）内，该 Process 状态保持占用，不会并发开下一单。

不要给后端配密钥，不要让后端去签盲盒，不要把 Spore 放到 Intention 里指望它被扫成可执行单。

---

## 10. 失败与退款路径

把「盒子没了就自动把钱退回去」写成 CID 的默认行为，是错的。现状只有这几条路：

| 情况 | 实际会发生什么 |
|------|----------------|
| 打开成功 | digest_ok：同一笔交易里付款被收下，Spore 转到受益人，状态重建 |
| filter 给出 4–7 | 后端在快照校验通过后，组 DigestIncompatible 退款，打到 `user_lock`。这是唯一的自动退款授权 |
| filter 给出 1，或请求过大被跳过 | 记日志，Intention 继续活着 |
| assemble 失败（包括目标 OutPoint 已经不 live、库存 lock 不对、Spore 形态不对、头寸不够付手续费） | 记录失败并可重试，Intention **继续锁在 CID 下**，不会自动退 |
| 有人用错误资产创建了 Intention | CID 花费时 29，自动退款也过不了 CID 校验；只能等用户侧能走的路径，或视为创建失败 |
| 一直没被成功消化，也没有 4–7 | 用户等到 10800 块，自己用 User Lock 做 TimeoutBurn，精确取回 |

### 10.1 「盒子已 spent」要不要判成可退款 reason

**第一版建议：不要。** assemble 失败时记录日志并可重试。Dapp 应告诉用户：要么等超时自己取回，要么（若运营方愿意）在链下协助解释，但不能绕过上述规则立刻退。

理由：

1. 当前 filter **没有** HostQuery，判不了 live。
2. 即使以后给 filter 接上查询，HostQuery 也只能回答「这个 OutPoint 现在还在不在」，不能回答「它是开给了这个受益人，还是被别人抢走，还是被 melt 了」。
3. 若把「不 live」一律写成 reason 7 或 6，则「已经交给该受益人」和「盒子没了该退」会被当成同一类，并自动退款。对「第二笔还锁着的付款、盒子却已经不在」这种情况，退款通常是合理的；但官方案例不能假装已经能在协议里把两种故事分开。

Dapp 在用户签字创建 Intention **之前**，应先查目标 OutPoint 是否仍活着、是否仍在库存 lock 下。这只能减少误付，不能替代链上规则。

### 10.2 「已交给该受益人」和「盒子没了该退」

目标是对的，但以当前 SSRI HostQuery 目录，**Process 在 filter / assemble 里做不到可靠的链上区分**。没有查历史花费交易的 syscall。

再把场景拆开，避免案例里写反：

- 若对应的 Intention 已经被成功的 digest 花掉，它不会再出现在扫描里，不存在「再付一次」或「再退一次」的问题。
- 若 Intention 还活着，说明这笔付款还没被 CID 消化。此时盒子却已经不在，无论是被另一笔 Intention 抢走，还是被运营方在链下提前转走，对这笔还锁着的付款而言，更干净的经济结果往往是退款。所谓「不应再退、也不应再付」，更像是「不要再转移一次 Spore」——这在盒子已不 live 时自然做不到——而不是「让这笔未消耗的付款继续锁到超时」。
- 若同一个受益人用两笔 Intention 指定同一个 OutPoint：第一笔成功后，第二笔会在 assemble 时因盒子不 live 而失败；第一版第二笔会一直等到 TimeoutBurn。若 Lucas 选择「不 live 就自动退」，第二笔可以走 4–7，这通常也是想要的。

因此第一版文档应诚实写：协议侧只保证「成功则同笔交割，失败则保留付款，达到超时后可自取」；「已交付 vs 该退」的精细区分留给下一版，并且那一版要么接受「不 live 一律退」的粗规则，要么增加能查花费历史的宿主机能力（那会动到执行器 / 后端，不再是纯 Dapp Process 能独立完成的）。

---

## 11. Testnet 最小可跑通切片

目标是一条能看懂的成功路径，外加一条「盒子没了不会自动退」的观察路径。不在切片里做随机、Cluster、xUDT 或批量。

1. 在 testnet 部署本 Process 代码与状态（新 Type ID），按官方 CID v0.1.4 身份绑定 lock args。
2. 铸造 1–2 个内容很小的 Spore（注意 occupied 容量），锁进库存 lock。
3. 本地启动官方 daemon，loopback 登记本 Process。静态 `[[cell_deps]]` 可以加上 Spore 代码 cell；漏配时 assemble 会补上当前部署的 outpoint。
4. 用自备工具创建一笔纯 CKB Intention：payload 为受益人 + 仍活着的盒子 OutPoint，User Lock 为付款人。
5. 等后端提交 digest。预期：同一笔交易里盒子转到受益人，付款到金库，状态重建。用浏览器或节点核对三个输出，而不是只看后端日志。
6. 再对**同一个已经花掉的 OutPoint** 创建第二笔 Intention。预期：filter 若只看 payload 形态仍可能接受；assemble 失败；Intention 继续活着；**不应**出现自动退款。Dapp 要能把「盒子已不可用，等待超时取回」显示出来。
7. （可选，不必在第一次演示里做完）等到或在测试链上构造满 10800 块的条件，演示 TimeoutBurn 由用户自己取回。不要在教程里把这一步写成「Dapp 一键退款」。

切片过程中不要改 CID lock，不要用官方示例 Process 去消化这些带 OutPoint payload 的 Intention。

---

## 12. 第一版明确不做的事

- 改 CID lock、改官方 CID 代码 cell、改 `deployment/` 充当自己的发布记录。
- 把 Spore 或 Cluster 当作 Intention 资产锁进 CID。
- 在 digest 之外另发一笔交易 mint / 转 Spore，再声称「付款已由 CID 保证开箱」。
- 随机抽取、可被后端或运营方挑选的开箱结果。
- digest 当时 mint 新 Spore（含 Cluster 所有权证明、内容选择）。
- 自动把「目标 OutPoint 已 spent」判成 filter 4–7（除非第 13 节改判，并先解决 HostQuery 接线）。
- 在 SSRI 里「证明已经交给该受益人」。
- 复用 `cid_process_example` 的受益人转账语义，或在其代码 Type ID 上原地升级。
- 官方 CLI v1 直接作为本案例的 Intention 构造器（可在文档里提到它，但要写清缺口）。
- 把未合并的合约 PR #20 当作可用工具链。
- xUDT 付款、批量大于 1、AMM / Swap、多盒子打包、二级市场。
- 给后端配密钥、让后端签名、在非 loopback 上裸奔登记 API。
- 在修复阶段或案例文稿阶段做新的 testnet 花费（本文只规划，不执行）。

---

## 13. 必须先问清楚的分歧（只有两个）

其余选择本文已给出第一版默认值，开发时按默认走即可。这两点会改变退款故事和资金流，需要 Lucas 拍板。

### 分歧 A：已决定。盒子已经不 live 时，第一版不自动退款。assemble 失败可重试，用户走 TimeoutBurn。

- **建议（默认）：不要。** filter 不因 spent 给出 4–7；assemble 失败可重试。用户等 TimeoutBurn，或以后再升级规则。官方案例应把这个限制写在显眼处，避免读者以为「打不开就会立刻退钱」。
- 备选：把「目标 OutPoint 不 live」一律视为可退款（例如 reason 7）。这需要先确认并实现「filter 也能用 HostQuery」——今天的执行器和后端 **还没有** 这条接线，那就不只是写一个自定义 Process，而要动官方执行器 / 后端。即便接上，也只能做「不 live 就退」，不能链上区分「已交给该受益人」。

### 分歧 B：用户的 CKB 付款收到哪里？

示例 Process 会把同一笔资产转到受益人，这不适合买盒子。本案例必须把付款和 Spore 拆开。

- **已按默认采纳：** 付款输出到一个写在 Process 政策里的金库 / 运营方 lock（可以是状态 cell data 里的固定 Script，或合约常量）。Process 状态仍只承担矿工费，不要把货款和状态头寸混在一起，以免和手续费、occupied、exit 37 缠成一团。
- 备选：把 CKB 货款并入重建后的 Process 状态容量。实现更省一个输出，但状态会越来越大，提现和手续费规则都要另写。

---

## 14. 待确认（文档或接线尚未写死的点）

下面这些不是「可以随便编一个 API」的地方，案例实施时要再对一次源码或官方页。

- 官方是否提供、或计划提供一个允许第三方 Process 登记的公共 daemon；若无，案例默认「开发者自跑 daemon」。
- Spore / Cluster 的 testnet outpoint 可能再次搬家，部署前以 spore-contract VERSIONS.md 的当前记录为准（第 6.1 节已列出 2026-11-25 那次重部署的值）。
- 若分歧 A 选「自动退」：为 filter 注入 HostQuery 是否接受作为官方后端 / 执行器的扩展；这超出纯 Dapp 范围。
- 本 Process 自己的 CKB 存款下限具体取多少（协议没有统一地板；示例是 600 CKB）。建议在实现前定一个明确数字，三处（filter / assemble / Verify）共用。
- 金库 lock 的具体形态（分歧 B）以及是否允许运营方更换金库（若允许，必须写在状态 data 里并由 Verify 约束，不能让后端临时改）。
- 后端对「客人多出来的输入」的完整拒绝条件，除 README 已写的「必须活着、不能是未选中的 Intention、不能是绑定本 CID 的另一 Process 状态」之外，实施时应对 `digest_loop` / 校验路径再读一遍，以免遗漏。
- Spore 转移是否在所有已部署版本上都强制 capacity 与 data 完全不变——本文按官方操作文档的「除 lock 外字段保持不变」来写；若所选网络上的脚本版本有出入，以该版本合约为准。

---

## 15. 案例文档以后可以按这个大纲展开

1. 这不是随机盲抽（本文第 1 节）
2. 你能复用什么、必须自己写什么（第 3 节）
3. 准备库存与 Process（第 6、7、9 节）
4. 用户如何下一单（第 5 节）
5. 一笔成功的 digest 里有哪些输入输出（第 8.3 节）
6. 打不开时钱去了哪里（第 10 节）
7. 在 testnet 上最小跑通（第 11 节）
8. 常见误区：把 Spore 锁进 CID、digest 外卖盒子、指望 assemble 失败自动退、复用示例 Process、用官方 CLI v1 塞 OutPoint

写到这里，独立开发者应能判断工作量主要在自定义 Process 和库存 lock，而不在 CID lock 本身。
