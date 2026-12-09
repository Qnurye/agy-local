# agy-local

本地的 Antigravity 调试开发工具，基于 Rust 单文件二进制构建，适用于 macOS 12 及以上（Apple Silicon 与 Intel）。

`agy-local` 在本机回环地址（`127.0.0.1:443` 与 `[::1]:443`）运行一个 `nobody` 权限守护进程，仅对 `/v1internal:loadCodeAssist` 返回指定套餐的模拟 JSON，其余模型请求按帧流式透传到真实的 Google 服务（支持 HTTP/2、SSE 与 trailers）。无需局域网网关，差旅或任意网络下只要本机能访问 Google 服务即可直接使用。

## 快速安装

仓库公开并发布 Release 后，新 Mac 一条命令安装并启动默认 `ultra` 套餐：

```sh
curl -fsSL https://github.com/Qnurye/agy-local/releases/latest/download/install.sh | sh
```

安装并指定 `pro` 套餐：

```sh
curl -fsSL https://github.com/Qnurye/agy-local/releases/latest/download/install.sh | sh -s -- --tier pro
```

仓库处于私有状态时，已登录 `gh` 的同事使用：

```sh
gh release download -R Qnurye/agy-local --pattern install.sh -O - | sh -s -- --tier pro
```

首次安装会在图形界面弹出一次 macOS 系统钥匙串管理员授权框，用于信任本机独立生成的受限根 CA（仅允许目标域名，根私钥签发叶证书后即在内存中销毁，永不落盘）。升级只需重复执行安装命令。

## 常用命令

```sh
agy-local start                # 启动或热切换至默认 ultra 套餐
agy-local start --tier pro     # 启动或热切换至 pro 套餐
agy-local start --payload ./custom.json
agy-local status               # 查看运行状态（无需 sudo）
sudo agy-local doctor          # 全面体检并重新探测上游路由
agy-local stop                 # 停止服务并恢复 /etc/hosts（保留本机证书，下次启动免弹窗）
agy-local uninstall            # 彻底移除 agy-local 创建的全部文件、证书与配置
agy-local purge-legacy         # 清理旧版 192.168.31.22 hosts 行与 Prism 共享 CA
agy-local payload --tier ultra # 打印内置套餐 JSON
```

## 核心特性

- **最小权限守护进程**。`launchd` 创建回环 `443` 端口与控制套接字后移交给 `nobody` 进程，解析网络流量的常驻进程不持有 `root` 权限。
- **多网络防环路透传**。不经 `/etc/hosts` 解析上游，自动适配透明 Fake-IP 网关、本机 TUN、系统代理、调用者代理与双栈直连，并在 TCP、TLS、HTTP 三层拦截代理回环。
- **单机隔离 PKI**。每台 Mac 独立生成带 `critical NameConstraints` 的 ECDSA P-256 根 CA，信任限定 `-p ssl`，卸载时按账本精确 SHA-256 清理。
- **幂等并发与安全回滚**。重复或并发执行 `start` 只保留单个实例；首次启动失败自动还原全部改动；切换套餐失败保留上一个可用实例且不中断现有连接；撤销只处理本工具自身改动。

## 发布新版本

1. 更新 `Cargo.toml` 中的 `version` 并提交到 `main`。
2. 推送匹配的标签触发 GitHub Actions 自动构建 `universal2`（`arm64` + `x86_64`）二进制与 `install.sh`：

```sh
git tag v1.0.0
git push origin v1.0.0
```

## 本地开发与测试

```sh
cargo test --locked --features fault-injection
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
```
