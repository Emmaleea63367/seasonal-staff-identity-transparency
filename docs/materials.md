## 临时工作人员身份目录的资料
JSON 文件为 UTF-8。每张表有 `id`，该编号在所属集合中唯一。空字符串表示没有值或不适用。零是明确观测值。除另有说明，数字时间以资料所用当地营业日的零点起算，单位为分钟。带发生与接收时间的记录保留两者，单独给出一项的记录无需再推定另一项。时间窗口含起点、不含到期点，日期另有日期规则。

### `personnel.json`
人事台合成实名关系及可参加的上岗班次。
字段为 `id`、`agency`、`subject`、`credential`、`shift`。

### `venues.json`
场馆核验端只办理本馆的上岗认证，可分别接收不同目录的检查点。
字段为 `id`、`agency`、`admission`。

### `observations.json`
馆端取得原有目录凭据及见证的时间，不等于检查点的发布时间。
字段为 `id`、`venue`、`checkpoint`、`knowledge_time`。
所用外部记录引用为 `venue` 对应 `venues.id`。

### `admissions.json`
上岗请求与外部人员端已有办理确认。happened 为空表示只有请求。
字段为 `id`、`venue`、`person`、`credential`、`requested`、`happened`、`checkpoint`。
所用外部记录引用为 `venue` 对应 `venues.id`、`person` 对应 `personnel.id`。

### 检查点交换格式
`wire/` 中记录的签名以 Ed25519 生成。验签材料为 value 的紧凑 UTF-8 JSON，键按字典序排列，非 ASCII 字符直接编码，不含结尾换行。signature 用标准 Base64。
树结构按 RFC 9162 第 2.1 节使用 SHA-256。叶为 0x00 后接上述 JSON；内节点为 0x01 后按左右顺序接两个原始 32 字节散列。index 从零开始。包含与一致性路径保留传输顺序，散列用十六进制。available 和 venue 是证明可用的场馆及时间，不能根据资料文件中出现某检查点就假定它与证明同时可用。
guide-coop 与 park-group 分别只认 guide-directory 和 park-directory 为本方目录发布签名。witness-east 与 witness-west 是独立见证。witness-coverage 可按自己核实的范围证明某些具名凭据未被冲突部分改变，声明明确列出覆盖的分支。review-office 可以复核目录方给出的替代检查点和相应受影响人员凭据，不能代目录方签检查点。证件编号和代次共同识别当次可出示的证件。
