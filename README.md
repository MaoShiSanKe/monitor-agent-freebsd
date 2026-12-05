# monitor-agent-freebsd

[monitor](https://github.com/monitor-probe/monitor) 的 FreeBSD agent。采集本机指标，经 WebSocket 上报 hub。

静态链接单文件，无运行时依赖，常驻内存数 MB，普通用户可运行。

## 特性

- 直接读 `sysctl(3)`、`getifaddrs(3)` 与 `getfsstat(2)`，不依赖 sysinfo
- 磁盘用量按 `df(1)` 的 `Used` 口径统计
- 在 jail 中，部分指标可能反映宿主机的读数

## 安装

在 hub 的面板添加节点，将命令里的地址和 token 换成面板给出的值，在 FreeBSD 节点上执行。

```sh
fetch -qo - https://github.com/MaoShiSanKe/monitor-agent-freebsd/releases/latest/download/install.sh |
  sh -s -- --server https://hub.example.com --token 'NODE_TOKEN'
```

脚本从 GitHub Releases 下载并校验预编译的 amd64 二进制，保存 token 并启动 agent。安装完成后在面板确认节点在线。 [发布页](https://github.com/MaoShiSanKe/monitor-agent-freebsd/releases)

普通用户安装在 `~/.local/share/monitor-agent-freebsd`，由 `daemon(8)` 托管，开机启动需自行配置。以 root 安装时使用 `rc.d`。已在 FreeBSD 14.3 amd64 的普通用户环境验证。

把 `sh -s --` 后的参数换成 `--upgrade` 或 `--uninstall` 即可升级或卸载。已有手工部署时，先停用旧启动项和旧进程，再用原节点的 token 安装。

## 运行

```sh
chmod +x monitor-agent-freebsd-x86_64-unknown-freebsd
./monitor-agent-freebsd-x86_64-unknown-freebsd --server https://hub.example.com --token 'NODE_TOKEN'
```

通用参数和面板操作见上游文档。 [monitor 文档](https://monitor-document.pages.dev/)

## 构建

在 FreeBSD amd64 上构建静态版需要 Rust stable 和本机 C 工具链。

```sh
RUSTFLAGS='-C target-feature=+crt-static' \
  cargo build --release --locked --target x86_64-unknown-freebsd
```

产物位于 `target/x86_64-unknown-freebsd/release/monitor-agent-freebsd`。

## 许可

MIT，协议实现保留上游署名。 [LICENSE](LICENSE) · [上游 Agent](https://github.com/monitor-probe/agent)
