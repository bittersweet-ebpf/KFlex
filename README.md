# KFlex / Redis

单核 Vanilla Redis 基线，以及后续的 eBPF、eBPF+kfunc 与 Aegean Redis 卸载对比。本机是 server，`memtier_benchmark` 在 client 上执行。本仓库不改 Linux 内核，也不复现论文里改过的 KFlex 6.9 内核。

KFlex 论文的 Redis 路径全部走 TCP：GET、SET、ZADD。压测客户端用 Redis 协议的 `memtier_benchmark`。当前目录先把 Vanilla Redis + 远程 memtier 跑通，卸载实现随后再加。

## 运行方法

在仓库根目录安装依赖：

```bash
sudo ./scripts/setup.sh
./scripts/client.sh
```

- `setup.sh` 在 server 上用 dnf 安装 `redis`（`redis-server` / `redis-cli`）以及原有编译依赖。
- `client.sh` 在 client 上用 dnf 安装编译依赖和 `redis`，再编译安装 `memtier_benchmark`。Redis 官方 RPM 与 TencentOS 不匹配：el8 包依赖 `libevent.so.6`，el9 包依赖 `OPENSSL_3.2`，本机分别是 `libevent.so.7` 和 OpenSSL 3.0。

启动单核 Vanilla Redis（普通用户运行，脚本内部按需提权）：

```bash
cd project/kflex
./run_redis.sh start
./run_redis.sh status
```

在 **client** 上跑 memtier。本机不要直接跑，统一从 server SSH 过去：

```bash
# 在 client 上执行，目标是 server eth1
ssh -p 36000 kwanyuzhang@21.130.209.230 \
  'memtier_benchmark -s 21.130.209.150 -p 6379 --protocol=redis \
     -t 8 -c 4 --pipeline=4 -d 64 --key-maximum=1000 \
     --ratio=1:0 --key-pattern=G:G --distinct-client-seed \
     --hide-histogram --test-time=10'
```

KFlex 仓库示例命令是：

```bash
memtier_benchmark -s <hostname> -p 6969 --protocol=redis -d 64 -n 10000 -t 64 --ratio 10:90
```

本项目默认端口用 Redis 的 `6379`。读写比用 `--ratio SET:GET`，例如 `1:9` 表示 10% SET / 90% GET。`--key-pattern=G:G` 配合 Zipf 风格的高斯 key 访问。

停掉 Redis：

```bash
./run_redis.sh stop
```

Server / client IP 与 SSH 端口来自仓库根目录 `config.yaml`。网卡固定为 server `eth1`、client `eth1`。Redis 监听 `6379`，单核运行。

## 结果

测试条件会在第一次完整对比后补上。当前先保证：

1. server 上 `redis-server` 可启动并 `PING` 通
2. client 上 `memtier_benchmark` 能对 `server_ip:6379` 打出 Redis GET/SET
