# ngx_stream_mieru_module

mieru 协议的 nginx stream 动态模块。

## 依赖

Debian/Ubuntu:

```bash
sudo apt-get install -y build-essential libpcre2-dev zlib1g-dev curl
```

libsodium（二选一）：

- **系统包**：`sudo apt-get install -y libsodium-dev`
- **本地构建**（无 sudo）：`scripts/fetch-libsodium.sh` 会下载 libsodium 1.0.20 stable 源码，编译并安装到 `build/deps/`（不污染系统）。`make module` 会自动调用该脚本；检测到系统已安装 libsodium-dev 时自动跳过。

## 支持的 nginx 版本

nginx **1.25+**（动态模块，`--with-stream`）。

## 构建

```bash
make module        # 下载 nginx 源码并编译 build/ngx_stream_mieru_module.so
```

`NGINX_VERSION` 环境变量可覆盖默认版本（默认 1.28.0）。

## 加载

在 `nginx.conf` 顶层：

```nginx
load_module /path/to/ngx_stream_mieru_module.so;

stream {
    server {
        listen 9000;
        mieru on;
        proxy_pass 127.0.0.1:8080;
    }
}
```
