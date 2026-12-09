# 文件快递柜 · 安装与使用文档

浏览器端加密的文件与文字传输工具：上传得到 6 位取件码，凭码或凭链接取件，服务器只存密文。

- 前台：`https://你的域名/`
- 后台：`https://你的域名/admin`

---

## 一、环境要求

| 项目 | 要求 |
|---|---|
| 部署方式 | Docker（推荐）或 Python 3.10+ |
| 内存 / 磁盘 | 512 MB 内存即可；磁盘取决于存量（可改存对象存储） |
| 域名与 HTTPS | **必须**。浏览器加密 API（WebCrypto）只在 HTTPS 或 localhost 下可用，没有 HTTPS 加密功能直接不可用 |
| 反向代理 | nginx / Caddy 任选其一（把 HTTPS 流量转给本服务） |

---

## 二、安装部署

### 方式 A：Docker Compose（推荐）

```bash
git clone https://github.com/ChenJay88/wjkdg.git
cd wjkdg
docker compose up -d --build
```

服务监听在 `127.0.0.1:3003`，数据全部在 `./data` 目录里。

### 方式 B：Docker 单命令

```bash
docker build -t wjkdg .
docker run -d --name wjkdg --restart unless-stopped \
  -p 127.0.0.1:3003:8000 -v /opt/wjkdg/data:/data \
  -e TZ=Asia/Shanghai wjkdg:latest
```

### 方式 C：纯 Python

```bash
pip install -r requirements.txt
DATA_DIR=./data gunicorn -b 0.0.0.0:8000 -w 2 --threads 4 --timeout 300 app:app
```

### 反向代理（nginx 示例）

```nginx
server {
    listen 443 ssl;
    server_name wjkdg.com;

    # 证书路径略（可用 acme.sh / certbot 申请）

    client_max_body_size 520m;   # 必须 ≥ 后台里设置的单文件上限

    location / {
        proxy_pass http://127.0.0.1:3003;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
```

注意：

- 前面还套了 Cloudflare 时不用改配置，程序会自动读 `CF-Connecting-IP` 作为真实 IP（用于上传限额和登录限速）。
- HTTP 请做 301 跳转到 HTTPS。

### 首次启动

1. 打开 `https://你的域名/`，能看到「文件快递柜」前台即部署成功。
2. 打开 `https://你的域名/admin`，用**初始密码**登录。初始密码在首次启动时自动生成，写在数据目录的 `admin-password.txt` 里：
   - Compose 部署：`./data/admin-password.txt`
   - Docker 单命令：`/opt/wjkdg/data/admin-password.txt`
3. 登录后第一时间在后台「修改管理员密码」里改掉它。

---

## 三、使用说明（前台）

### 寄件

1. 选「传文件」（点选或拖拽，单文件上限见后台设置，默认 100 MB）或「传文字」（粘贴文本）。
2. 选有效期：1 小时 / 1 天 / 7 天 / 30 天；需要的话勾选「阅后即焚」（被成功取走一次后立即销毁）。
3. 点「加密并生成取件码」。内容先在你的浏览器里加密，再分片上传。
4. 成功后页面显示 **6 位取件码**和**取件链接**，并自动把两者复制到剪贴板，直接粘贴发给对方即可。

### 取件

两种方式任选：

- **打开取件链接**（形如 `https://wjkdg.com/#AB12CD`）：页面自动取件并解密，文件直接开始下载，文字直接显示，全程不用点任何按钮。
- **输取件码**：打开前台 →「取件」→ 输入 6 位码 → 查询 →「取回并解密」。

### 关于取件码

- 取件码由 31 个不易混淆的字符组成（不含 I、L、O、U、0、1），不区分大小写。
- **取件码就是解密钥匙**：加密密钥由取件码在浏览器里派生（新件使用 Argon2id 内存型慢哈希；旧件的 PBKDF2 派生继续兼容），服务器只存密文、不知道码就解不开任何内容。
- 所以取件码请像密码一样私下传递，不要发到公开场合；码丢了内容就找不回来，管理员也解不开。

---

## 四、后台管理

登录 `/admin` 后有四块：

### 1. 概览

在存件数、密文总大小、今日上传数、数据盘剩余空间、各存储后端的件数与占用、当前默认存储。

### 2. 传输设置

| 设置 | 说明 | 默认 |
|---|---|---|
| 允许上传 | 总开关。关掉后前台不能寄件，取件不受影响 | 开 |
| 单个文件大小上限 | 1–500 MB（500 MB 是程序硬上限） | 100 MB |
| 文字长度上限 | 单件文字的最大字数 | 200000 |
| 在存总件数上限 | 0 = 不限。达到后新的上传会被拒绝（提示柜子已满） | 0 |
| 每个 IP 每天上传上限 | 0 = 不限。按真实 IP 计数 | 0 |

改完点保存立即生效，前台的上限提示会自动同步。

### 3. 存储设置

新上传默认存到选中的后端；**已经存好的件不受影响**，每件都记着自己的后端，取件时自动回源。填好配置先点「测试连接」（会真实写入并回读一个小探针文件），通过后再切换默认存储。

**本机磁盘**：存在数据目录的 `blobs/` 下，无需配置。

**S3 兼容对象存储**（AWS S3 / Cloudflare R2 / MinIO / 阿里云 OSS / 腾讯云 COS）：

| 字段 | 填法 |
|---|---|
| Endpoint | AWS 留空；其他服务商填它的 S3 兼容地址 |
| Bucket | 桶名，需提前在服务商那边建好 |
| Region | AWS 填桶所在区域（如 `ap-northeast-1`）；R2 填 `auto` |
| 对象前缀目录 | 桶内子目录名，如 `wjkdg` |
| Access Key / Secret Key | 服务商控制台生成的密钥对 |
| Path-style 寻址 | MinIO 必须勾选；R2 建议勾选；AWS 不勾（虚拟主机方式） |

示例：

- **Cloudflare R2**：Endpoint `https://<账户ID>.r2.cloudflarestorage.com`，Region `auto`，Path-style 勾选
- **AWS S3**：Endpoint 留空，Region 填实际区域，Path-style 不勾
- **MinIO**：Endpoint `https://minio.example.com`（或内网 `http://minio:9000`），Region `us-east-1`，Path-style 勾选
- **阿里云 OSS / 腾讯云 COS**：Endpoint 和 Region 按服务商「S3 兼容」文档填，先点测试连接验证，不通就切换 Path-style 勾选状态再试

**WebDAV**（Nextcloud / 群晖 / Alist）：

| 字段 | 填法 |
|---|---|
| 地址 | 目标文件夹的完整 WebDAV URL |
| 存放子目录 | 在该地址下再建一层子目录名 |
| 用户名 / 密码 | WebDAV 账号（建议用应用专用密码） |

示例：

- **Nextcloud**：地址 `https://cloud.example.com/remote.php/dav/files/<用户名>`，子目录如 `快递柜`
- **群晖**：先在套件中心启用 WebDAV Server，地址 `https://NAS地址:5006/<共享文件夹名>`
- **Alist**：地址 `https://alist.example.com/dav/<挂载路径>`

### 4. 文件列表

按取件码搜索、分页查看所有在存件（类型、大小、存储后端、上传/到期时间、下载次数、是否阅后即焚），可逐件删除——删除后取件人立即无法再取。

---

## 五、数据与运维

### 数据目录结构

```
data/
├── items.db            # SQLite：件目记录 + 全部设置（含存储密钥、后台密码哈希）
├── blobs/              # 本机后端的密文文件
├── tmp/                # 上传临时文件与分片会话（自动清理）
├── secret_key          # 会话签名密钥
└── admin-password.txt  # 初始后台密码（改密后同步更新）
```

### 备份

停容器后打包整个 `data/` 目录即可（数据库和密文必须一起备份）：

```bash
docker compose stop
tar czf wjkdg-backup-$(date +%F).tar.gz data/
docker compose start
```

用 S3/WebDAV 后端时，`data/` 里只有数据库——**数据库和对象存储要一起备份**，丢了数据库，桶里的密文也找不到对应的取件码。

### 升级

```bash
git pull
docker compose up -d --build
```

数据库结构会自动迁移，老数据不受影响。

### 清理机制

- 过期件：每 10 分钟自动删除（记录 + 对应后端的密文一起删）。
- 阅后即焚件：第一次成功取件后立即删除。
- 未完成的分片上传会话：1 小时后自动清理。

---

## 六、常见问题

**打开页面点加密没反应 / 提示加密失败**
几乎都是没上 HTTPS。WebCrypto 只在 HTTPS 或 `localhost` 下可用，给域名配好证书并强制跳转 HTTPS。

**上传大文件报 413**
两处限制取更小值：nginx 的 `client_max_body_size` 和后台「单个文件大小上限」。把 nginx 的值调到不小于后台设置（示例里是 520m）。

**后台登录提示「尝试次数太多」**
同一 IP 连续输错 10 次会锁定 10 分钟。等一会儿再试；如果前面套了代理/CDN，确认真实 IP 头有传进来（见反代示例），否则所有访客共用一个计数。

**S3 测试连接失败**
依次检查：Bucket 是否已建、密钥是否有该桶的读写权限、Region 是否正确、Path-style 勾选状态与服务商要求是否一致。报错信息会显示服务商返回的原始错误。

**取件提示「没有这个取件码」**
码输错（注意没有 I/L/O/U/0/1 这几个字符）、已过期被清理、或阅后即焚件已经被取走，都会是这个提示。

**浏览器标签页图标还是旧的**
favicon 缓存很顽固，Ctrl+F5 强刷，或清一次站点数据。

**取件链接打开后没自动下载**
个别浏览器会拦截自动触发的下载，看页面提示点「取回并解密」手动取一次即可。

---

## 七、安全建议

- 后台密码用强密码；后台地址本身不怕公开，但密码别复用其他网站的。
- 取件码走私聊发送，别和链接一起发到公开群/帖子里（有码就能取）。
- 容器端口只绑 `127.0.0.1`，对外只暴露反向代理的 443。
- 定期备份 `data/`；用对象存储时给桶开版本控制或生命周期策略前，先想清楚误删恢复需求。
- 访客上传的是密文，但你仍是服务提供方：建议在前台注明仅供个人文件传输，并利用总件数/IP 限额防滥用。
