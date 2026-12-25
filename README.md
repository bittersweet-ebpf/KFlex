# KFlex / Redis

单核 Vanilla Redis 基线，以及后续的 eBPF、eBPF+kfunc 与 Aegean Redis 卸载对比。本机是 server，`memtier_benchmark` 在 client 上执行。本仓库不改 Linux 内核，也不复现论文里改过的 KFlex 6.9 内核。

KFlex 论文的 Redis 路径全部走 TCP：GET、SET、ZADD。压测客户端用 Redis 协议的 `memtier_benchmark`。当前目录包含 Vanilla Redis 基线，以及内核 GET / 用户态 SET 的 eBPF cache 与 Aegean cache。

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
     -t 8 -c 4 --pipeline=1 -d 64 --key-maximum=1000 \
     --ratio=0:1 --key-pattern=G:G --distinct-client-seed \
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

## eBPF GET cache

`ebpf/` 是 BMC 式 TCP look-aside cache：内核只处理 GET 命中，SET / miss / 其他命令回到用户态 Redis。挂载点与 KFlex 相同，走 `sockops` + `SOCKHASH` + `SK_SKB`，不改内核。

```bash
./compile.sh
sudo ./ebpf/redis_cache ./ebpf/redis_kern.o /sys/fs/cgroup
```

`Ctrl-C` 会卸掉程序并打印 hit/miss 计数。当前实现只卸载单条完整 RESP 命令；`memtier` 请先用 `--pipeline=1`。内核命中要求 GET 请求 skb 不短于 RESP 回包，这样只需缩短 skb，不必拉长。`-d 64` 时回包 71 字节，默认 `memtier-` key 的 GET 只有三十字节左右；把 `--key-prefix` 加长到 52 字节后，请求变成 73–76 字节，就可以走内核命中。

## Aegean GET cache

`aegean/` 用 `AEGEAN_HOOK_SOCK_STREAM` 做同样的单命令 look-aside cache：GET 命中在内核 `CONSUME_REPLY`，SET / miss / 其他命令 `PASSTHROUGH` 给 Redis，`on_tx` 观察 Redis GET 回包填 cache。回包长度不受请求 skb 限制，默认短 key 的 `-d 64` 也可以内核命中。

```bash
./compile.sh aegean
make -C aegean load
sudo cat /sys/kernel/debug/aegean_redis/stats
make -C aegean unload
```

只接管加载之后新 `accept()` 的连接。`memtier` 仍先用 `--pipeline=1`。

统一压测入口（普通用户运行，内部按需提权；结果写入 `results/results.json`，供后续画图）：

```bash
python3 bench.py --exp get
python3 bench.py --exp rw
```

Server / client IP 与 SSH 端口来自仓库根目录 `config.yaml`。网卡固定为 server `eth1`、client `eth1`。Redis 监听 `6379`，单核运行。

## 结果

单 GET 对比条件：client `memtier_benchmark`，`-t 8 -c 4 --pipeline=1 --ratio=0:1 --key-maximum=1000 --test-time=10`，server 单核 Redis。先 SET 预热 1000 个 key，再只打 GET。

| 场景 | Vanilla ops/s | eBPF ops/s | Aegean ops/s |
| --- | ---: | ---: | ---: |
| `-d 16`，默认短 key，回包可装进 GET skb | 150693 | 270263 | — |
| `-d 64`，默认短 key，回包长于 GET skb | 149381 | 120037 | 326173 |
| `-d 64`，52 字节 key prefix，请求 73–76 字节、回包 71 字节 | 147007 | 302201 | — |

默认短 key 的 `-d 64` 复测里，Vanilla 为 144896 ops/s，Aegean 为 326173 ops/s（+125.1%），统计为 `hit_count=3260740`、`miss_count=1010`。长 key 的 `-d 64` 场景下，eBPF 统计为 `hit_count=3021017`、`miss_count=1012`。
