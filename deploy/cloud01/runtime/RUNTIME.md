# CLOUD-01 项目专用运行时（B1-R2 交付）

## 为什么需要

服务器实测 `/usr/bin/python3` 为 **3.10.12**，其加载的 SQLite 为 **3.37.2**。项目要求 Python ≥3.11 且实际 SQLite ≥3.51.3；`python3 -m venv` 不会升级解释器或 SQLite。因此必须使用**项目独立的解释器**，不得替换 `/usr/bin/python3`、修改系统默认值或影响同机已有服务。

## 选定来源

- 发行方：**astral-sh / python-build-standalone**（GitHub Releases，官方托管）。
- 资产类型：`install_only`，平台 `x86_64-unknown-linux-gnu`，CPython 3.12 或 3.13 的稳定补丁版本。
- 校验：使用发行版自带的 `SHA256SUMS`（或同名 `.sha256` 资产）核对下载文件；脚本要求调用方显式传入 `--sha256`，不匹配即失败。
- 门槛：解包后必须实测 `python -c "import sqlite3;print(sqlite3.sqlite_version)"` ≥ 3.51.3；不满足即**失败关闭**，不得继续安装。不同构建的 SQLite 版本可能不同，必须以实测为准。

> 本工作包（B1-R2）不下载、不安装运行时；真实资产 URL 与 SHA-256 在 B2 变更执行时从该发行页固定，并记录到变更单/回执。

## 目录与命令（B2 执行时）

```
/srv/pcloud/runtime/downloads/        # 已校验的压缩包
/srv/pcloud/runtime/python/           # install_only 解包内容
/srv/pcloud/venv/                     # 项目依赖 venv（由该解释器创建）
```

```sh
# 1) 在发行页选择 install_only / x86_64-unknown-linux-gnu 资产，
#    记录完整 URL 与 SHA256SUMS 中对应哈希。
sh deploy/cloud01/runtime/provision-runtime.sh \
  --dest /srv/pcloud/runtime \
  --asset-url '<pinned asset URL>' \
  --sha256 '<pinned SHA256>'
# 2) 成功时的输出必须包含 RUNTIME_OK ... sqlite=<>=3.51.3>
# 3) 由该解释器创建项目 venv 并安装 requirements.lock：
/srv/pcloud/runtime/python/python/bin/python3 -m venv /srv/pcloud/venv
/srv/pcloud/venv/bin/pip install --no-cache-dir -r /srv/pcloud/app/../../releases/<ver>/requirements.lock
```

（部署脚本在 B2 中通过 `--python /srv/pcloud/venv/bin/python` 选定同一解释器；预检、初始化、服务与诊断都使用它。）

## 资源与约束

- 运行时常驻磁盘约 80–150 MiB；venv 依赖另计。服务器磁盘可用约 23 GiB，满足。
- 不新增 Linux 客户端或专用接口；这是现有后台运行所必需的解释器。
- 不安装 WSL/Docker、不编译操作系统包、不替换系统 Python、不改 PATH 全局值。
- 若选定构建的 SQLite 仍低于 3.51.3：停止，换下一个已发布构建或改用发行方更新的构建；不得降低门槛或跳过校验。
- 运行时的安装/下载属于 B2 服务器写入，需在准确变更单中获得授权后执行。

## 本轮验证边界

本地只验证脚本的校验/解包/门槛逻辑（假压缩包与假解释器），**未下载或安装真实运行时**；真实 Linux 构建的 SQLite 版本与运行资源在 B2 首次部署时实测并记录。
