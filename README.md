# 加密工具平台

多工具平台，支持卡密登录系统。

## 功能

- 卡密登录（最多3设备同时在线）
- 管理后台（生成/管理卡密）
- BSC 代币分析工具

## 部署到 Railway

1. 创建 Railway 项目
2. 添加 PostgreSQL 数据库
3. 连接 GitHub 仓库
4. 设置环境变量：
   - `DATABASE_URL`（自动设置）
   - `ADMIN_PASSWORD=szyzs233..`
   - `JWT_SECRET=随机字符串`
5. 部署

## 本地运行

```bash
npm install
export DATABASE_URL="postgresql://..."
export ADMIN_PASSWORD="szyzs233.."
export JWT_SECRET="your-secret"
npm start
```

## 使用

1. 访问 `/admin.html` 登录管理后台
2. 生成卡密
3. 用卡密登录 `/login.html`
4. 使用工具

## API

### 认证
- POST /api/auth/login - 卡密登录
- POST /api/auth/verify - 验证token
- POST /api/auth/logout - 登出

### 管理
- POST /api/admin/login - 管理员登录
- POST /api/admin/keys/generate - 生成卡密
- GET /api/admin/keys - 查看卡密
- PUT /api/admin/keys/:key/disable - 禁用
- DELETE /api/admin/keys/:key - 删除
- GET /api/admin/sessions - 查看会话

### BSC工具
- POST /api/holders - 获取持有人
- POST /api/save-holders - 保存
- GET /api/tokens - 查看已保存
- POST /api/common-holders - 共同持有人
