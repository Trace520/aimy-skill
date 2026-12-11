# v3.8.2 二改说明（相对上游 main @ 78bbb84）

本分支是 `Prohao42/aimy-skill` 的本地二改，版本 `3.8.1 → 3.8.2`。
所有改动均为本地补丁，未改动上游其它功能。下面说明**与上游的区别**、**改在哪里**、**为什么改**。

---

## 一、改了什么（总览）

| # | 改动 | 与上游的区别 | 文件 |
|---|------|--------------|------|
| 1 | 修 CI 红标 | 上游 CI 卡在 Python 3.9；本分支改用 3.10 | `.github/workflows/ci.yml` |
| 2 | 反序列化 gadget 真链化 | 上游 payload 是骨架（收 `cmd` 但与命令无关）；本分支换成 JVM 实测可用的真实链 | `tools/deser_weaponizer.py`、`tools/java_gadget.py`（新增）、`data/deser_templates/*.bin`（新增） |
| 3 | 资源打包 | 上游 `data` 只打包 `*.json`；本分支补二进制模板 | `pyproject.toml`、`tools/resources.py` |
| 4 | 版本与文档 | 版本号、CHANGELOG、README、命令手册同步 | `tools/version.py`、`CHANGELOG.md`、`README.md`、`README_EN.md`、`docs/tool_guide.md`、`CLAUDE.md` |
| 5 | 测试 | 更新骨架断言 + 新增真实链测试 | `tests/test_deser_weaponize_coverage.py`、`tests/test_java_gadget_real.py`（新增） |

---

## 二、逐项说明

### 1. CI：Python 3.9 → 3.10
- **上游问题**：`.github/workflows/ci.yml` 的 test matrix 为 `["3.9", "3.11", "3.13"]`。
  新版 GitHub Runner 升到 Ubuntu 26.04 后不再提供 Python 3.9 x64，报错
  `The version '3.9' with architecture 'x64' was not found`，导致 `test (3.9)` 构建失败、
  其余 job 被 cancel，仓库 CI 长期红标。
- **改动**：matrix 改为 `["3.10", "3.11", "3.13"]`，`CLAUDE.md` 最低版本口径同步为 3.10。
- **为什么**：3.9 已 EOL，且 Runner 无对应包；3.10 是 `mcp>=1.0,<2` 等依赖要求的最低可用版本。

### 2. 反序列化 gadget：从骨架到真实链
- **上游问题**：`tools/deser_weaponizer.py` 里的 Java/Ruby/.NET builder 是骨架代码：
  - `build_java_runtime_exec(cmd)` / `build_java_processbuilder(cmd)` / `build_java_commonscollections(cmd)`
    接受 `cmd`，但生成的字节流与 `cmd` 完全无关，反序列化不会执行命令。
  - `build_java_urldns()` 里 `java.net.URL` 的 `serialVersionUID` 写的是 Java 1.1 旧值
    `0x6C526C5A4B9E72E7`，现代 JDK 上是 `-0x962537361AFCE472`，会直接 `InvalidClassException`。
  - `build_ruby_rce(cmd)` 返回固定 base64，与 `cmd` 无关。
  - `build_dotnet_rce(cmd)` 返回 17 字节静态骨架。
- **改动**：
  - 新增 `tools/java_gadget.py`：以真实 JVM（JDK17 + commons-collections 3.2.1）生成并验证过的
    CC6 / URLDNS 序列化流为**黄金模板**（存于 `data/deser_templates/*.bin`），通过 JOS
    `TC_STRING` 长度补丁把 `cmd` / callback URL 注入流中，其余 classdesc / handle /
    transformer 链字节原样保留，反序列化语义不变。
  - `deser_weaponizer.py` 的 `build_java_*` 改为委托给 `java_gadget`；
    `build_ruby_rce` 生成 cmd 真嵌入的 Marshal 流；`build_dotnet_rce` 生成 cmd 真嵌入的
    ObjectDataProvider XAML。
- **为什么**：ysoserial 风格 gadget 链手写逐字节极易出错（SUID / classdesc / handle 序号错一位就是
  `InvalidClassException`）。模板法以验证过的流为基底，只改字符串内容，可靠性高、可端到端复验。
- **实测**：CC6 模板及替换后的 payload 经 `ObjectInputStream.readObject()` 读回时，
  `Runtime.exec(cmd)` 确实执行（marker 文件创建）；URLDNS 模板触发 DNS 查询。

### 3. 资源打包
- `tools/resources.py` 新增 `read_bytes()`（原只有 `read_text()`）。
- `pyproject.toml` 的 `data` package-data 由 `["*.json"]` 改为 `["*.json", "deser_templates/*.bin"]`。
- **为什么**：按项目开发约定，运行时数据必须放包内并经 `tools.resources` 读取，否则 wheel 安装后丢文件。

### 4/5. 版本、文档、测试
- 版本统一 `3.8.1 → 3.8.2`（`tools/version.py` 单一版本源，README 徽章/安装命令同步）。
- `CHANGELOG.md` 新增 `[3.8.2] - 2026-12-11` 条目，完整记录上述变更与验证。
- `docs/tool_guide.md` 补 deser gadget 用法说明。
- `tests/test_java_gadget_real.py` 新增 12 用例（JOS 字符串长度不变量、命令/回调注入、
  gadget 类描述符保留、任意/中文命令）；`tests/test_deser_weaponize_coverage.py` 旧骨架断言同步更新。

---

## 三、验证结果

- `pytest tests/` 全量：**3044 passed**（零回归）。
- 相关测试：`tests/test_java_gadget_real.py` + `tests/test_deser_weaponize_coverage.py` = **56 passed**。
- `ruff check .` / `ruff format --check .`：全绿。
- JVM 端到端：CC6 payload 在 JDK17 上 `readObject()` 真实触发 `Runtime.exec`。
- wheel 构建：`aimy_skill-3.8.2-py3-none-any.whl`，确认 `java_gadget.py` 与两个模板在包内。
- 本机安装 + `--json doctor`：`ready=true`，必需依赖齐全。

---

## 四、注意

- 本分支仅含上述本地补丁，未同步上游后续提交。
- 所有 gadget 模板为验证用的中性占位（回调域名 `callback.example`、marker `/tmp/aimy_verify`），
  实际使用时由调用方注入目标命令 / 回调地址。
- 用途限于授权渗透测试 / CTF / 漏洞研究。
