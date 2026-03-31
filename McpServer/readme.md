# MCP Server

当前项目是一套基于 Jetty + Spring XML 装配的 OAuth + MCP Server。

- OAuth Server context: `/oauth`
- MCP Server context: `/mcp`
- Well-known discovery context: `/.well-known/*`

当前配置下：

- OAuth `issuer` = `http://localhost:7170/oauth`
- MCP `audience` = `http://localhost:7170/mcp`
- 默认激活的 MCP transport 是 SSE

## 当前入口

### OAuth 标准 path

这些 path 已经接到现有 `sid` 逻辑的适配层：

- `POST /oauth/token`
- `POST /oauth/register`
- `GET /oauth/jwks`
- `POST /oauth/revoke`
- `GET /oauth/client`
- `POST /oauth/client/update`
- `POST /oauth/client/rotate-secret`
- `POST /oauth/client/revoke`
- `POST /oauth/admin/rotate-secret`

### OAuth 兼容入口

旧的 dispatcher 入口仍然保留：

- `POST /oauth/`

请求体仍可使用：

```json
{
  "sid": "oauth-token",
  "param": {
  }
}
```

### Well-known discovery

当前已支持：

- `GET /.well-known/oauth-protected-resource`
- `GET /.well-known/oauth-protected-resource/mcp`
- `GET /.well-known/oauth-authorization-server`
- `GET /.well-known/oauth-authorization-server/oauth`

说明：

- 这两个文档由 [OAuthWellKnownServlet.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/web/OAuthWellKnownServlet.java) 动态生成
- 内容基于 [JwtAccessTokenService.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/service/oauth/JwtAccessTokenService.java) 里的 `issuer` / `audience`
- `conf/.well-known/jwks.json` 现在不是主路径，当前 JWKS 以 `/oauth/jwks` 为准

### MCP 入口

当前默认激活的是 SSE transport：

- `GET /mcp/sse`
- `POST /mcp/message`

`/mcp/stream` 和 `/mcp/stateless` 的 provider 已配置，但当前 alias 仍指向 SSE。要切换时请修改 [mcp.spm.xml](/d:/dp/git.maven/mcp-server/McpServer/conf/sys/mcp.spm.xml)。

## 认证模型

### Open service

当前 open service 仍包括：

- `oauth-client-register`
- `oauth-token`
- `oauth-jwks`
- `oauth-admin-rotate-secret`

对应的标准 path 里：

- `/oauth/register`
- `/oauth/token`
- `/oauth/jwks`
- `/oauth/admin/rotate-secret`

### Client secret

`client_secret` 主要用于换 token：

- `POST /oauth/token`
- 支持 `Authorization: Basic base64(client_id:client_secret)`
- 也支持把 `client_id` / `client_secret` 放在请求体里

### Access token

以下接口需要 `Authorization: Bearer <access_token>`：

- `GET /oauth/client`
- `POST /oauth/client/update`
- `POST /oauth/client/rotate-secret`
- `POST /oauth/client/revoke`
- `POST /oauth/revoke`
- `GET /mcp/sse`
- `POST /mcp/message`

### Admin credential

管理员强制轮换 secret：

- `POST /oauth/admin/rotate-secret`

请求体使用：

```json
{
  "login_id": "your login id",
  "password": "your password",
  "client_id": "your client id"
}
```

## Token / Secret / Key 行为

### Access token

- 格式：JWT
- 签名算法：RS256
- claim 中包含：
  - `iss`
  - `aud`
  - `jti`
  - `client_id`
  - `client_db_id`
  - `scope`

### Refresh token

- 格式：随机 opaque token
- 数据库中只存 hash
- refresh 成功后：
  - 旧 `refresh_token` 立刻失效
  - 旧 `access_token` 继续可用到自然过期

### Client secret

- 数据库中只存 `client_secret_hash`
- 注册或 rotate 时只回一次明文 secret
- rotate 后旧 secret 会进入 overlap 窗口
- 当前默认 overlap = `24h`

### JWT key

- 表：`M_MCP_KEYS`
- 状态：
  - `ACTIVE`
  - `ROTATED`
  - `REVOKED`
- 轮换周期默认约 `90` 天
- `/oauth/jwks` 返回 `ACTIVE + ROTATED`
- `REVOKED` 不进入 JWKS

## 数据库存储

### 主要表

- `M_MCP_CLIENTS`
- `M_MCP_SECRETS`
- `M_MCP_KEYS`
- `M_MCP_TOKENS`

### Token 表

[mcp-db.sql](/d:/dp/git.maven/mcp-server/McpServer/conf/sqlcray/mcp-db.sql) 中 `M_MCP_TOKENS` 当前存的是：

- `access_token_hash`
- `refresh_token_hash`
- `client_db_id`
- `key_db_id`
- `access_status`
- `refresh_status`
- `token_group_id`
- `parent_token_db_id`
- `access_expires_at`
- `refresh_expires_at`
- `last_used_time`

也就是说：

- DB 不存原始 `access_token`
- DB 不存原始 `refresh_token`
- 只存它们的 hash

## 关键文件

- [jetty.spm.xml](/d:/dp/git.maven/mcp-server/McpServer/conf/sys/jetty.spm.xml)
  - Jetty context 和 servlet path 映射
- [servlet.spm.xml](/d:/dp/git.maven/mcp-server/McpServer/conf/sys/servlet.spm.xml)
  - OAuth/MCP servlet bean 装配
- [mcp.spm.xml](/d:/dp/git.maven/mcp-server/McpServer/conf/sys/mcp.spm.xml)
  - MCP transport provider 配置
- [oauth-service.spm.xml](/d:/dp/git.maven/mcp-server/McpServer/conf/etc/data/oauth-service.spm.xml)
  - OAuth service bean、JWT、DB query/merge 配置
- [OAuthRouterServlet.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/web/OAuthRouterServlet.java)
  - 标准 `/oauth/*` path 到旧 `sid` 的适配层
- [OAuthWellKnownServlet.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/web/OAuthWellKnownServlet.java)
  - `/.well-known/*` 文档输出
- [AuthParamDispatcher.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/web/AuthParamDispatcher.java)
  - 旧 `/oauth/` + `sid` dispatcher
- [JwtKeyService.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/service/oauth/JwtKeyService.java)
  - JWT key 加载、轮换、JWKS key set
- [JwtAccessTokenService.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/service/oauth/JwtAccessTokenService.java)
  - JWT issue / validate / public JWKS
- [OAuthAuthorizationService.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/service/oauth/OAuthAuthorizationService.java)
  - token hash 持久化和查找

## 文档

- OAuth / MCP 测试说明：[oauth-test-guide.md](/d:/dp/git.maven/mcp-server/McpServer/readme/oauth-test-guide.md)
- Agent 调用链说明：[agent-mcp.txt](/d:/dp/git.maven/mcp-server/McpServer/readme/agent-mcp.txt)
