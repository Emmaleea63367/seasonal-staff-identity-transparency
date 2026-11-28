# 临时工作人员身份目录
这里保管各业务方交换的本地合成资料。编号、地址和身份均为演练专用。
使用 Python 3.11。如当前环境尚未安装依赖，先运行 `python3 -m pip install -r requirements.txt`。

字段定义和外部资料约定见 [资料说明](docs/materials.md)，核验规则见
[核验流程](docs/verification.md)。

```sh
python3 materials.py
python3 materials.py personnel
python3 -m compileall -q materials.py identity tests
python3 -m unittest discover -s tests
```

资料工具可列出资料集合或读取某一集合。测试核对资料格式、业务引用以及适用的协议样本。

## 本地演练

`identity` 包实际核验 `wire/` 中的 Ed25519 签名、RFC 9162 包含证明与一致性证明，
并结合 `materials/` 中的人事班次、场馆观察和已办决定给出结果。状态写入
`.identity-state.json`（已被忽略），资料文件不会被修改。

```sh
# 受信检查点、扩展关系与冲突范围
python3 -m identity checkpoints

# 场馆按机构看到的版本；仅在场馆自己观察到同规模异摘要时才报冲突
python3 -m identity venue V-1 --at 560

# 核对两个检查点是否同一记录序列的扩展
python3 -m identity compare coop-prefix coop-round-b --venue V-2 --at 552

# 办理待办上岗请求（或只办某一条）
python3 -m identity decide
python3 -m identity decide A-2

# 核验/受理一次证件出示：机构、具名人员、证件代次、本次班次
python3 -m identity verify --venue V-1 --subject g92 --credential C-92 --epoch 2 --shift morning --at 560
python3 -m identity present --venue V-1 --subject g55 --credential C-55 --epoch 4 --shift morning --at 553

# 值班员：哪些场馆的认证被限制、缺哪类证据、哪些已办决定待复核
python3 -m identity duty --at 560

# 工作人员：自己当前上岗认证的下一步
python3 -m identity staff g92

# 恢复：先核对修订发布与独立复核，再重新核定受影响人员证件
python3 -m identity recover --at 610
python3 -m identity recover --apply --at 610
python3 -m identity recover --recredential --at 610

# 不含其他机构身份资料的本机构排班
python3 -m identity schedule --venue V-1 --agency park-group
```

所有命令都接受 `--at`（营业日零点起的分钟数）以重放当时可见的材料；省略时按
当前全部已交换材料判断。
