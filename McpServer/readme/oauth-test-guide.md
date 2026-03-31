# OAuth / MCP Test Guide

## 1. 基础地址

- OAuth base: `http://localhost:7170/oauth`
- MCP base: `http://localhost:7170/mcp`
- 当前 issuer: `http://localhost:7170/oauth`
- 当前 audience: `http://localhost:7170/mcp`

当前系统同时支持两种 OAuth 调用方式：

1. 标准 path 方式
2. 旧 `/oauth/` + `sid` 兼容方式

测试时建议优先走标准 path。

## 2. Discovery

### 2.1 Protected Resource Metadata

```bash
curl -X GET "http://localhost:7170/.well-known/oauth-protected-resource/mcp"
```

期望：

- 返回 JSON
- `resource = http://localhost:7170/mcp`
- `authorization_servers` 包含 `http://localhost:7170/oauth`

### 2.2 Authorization Server Metadata

```bash
curl -X GET "http://localhost:7170/.well-known/oauth-authorization-server/oauth"
```

期望：

- 返回 JSON
- `issuer = http://localhost:7170/oauth`
- `token_endpoint = http://localhost:7170/oauth/token`
- `registration_endpoint = http://localhost:7170/oauth/register`
- `jwks_uri = http://localhost:7170/oauth/jwks`
- `revocation_endpoint = http://localhost:7170/oauth/revoke`

## 3. JWKS

### 3.1 标准 path

```bash
curl -X GET "http://localhost:7170/oauth/jwks"
```

### 3.2 兼容 sid

```bash
curl -X POST "http://localhost:7170/oauth/" \
  -H "Content-Type: application/json" \
  -d '{
    "sid": "oauth-jwks",
    "param": {}
  }'
```

期望：

- 返回 JSON
- 包含 `keys`
- key 里的 `alg = RS256`
- 返回的是 `ACTIVE + ROTATED` key
- 不返回 `REVOKED` key

## 4. Client Register

### 4.1 标准 path

```bash
curl -X POST "http://localhost:7170/oauth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "oauth-test-client",
    "description": "current oauth test client",
    "grant_type": "client_credentials,refresh_token",
    "scope": "read",
    "access_token_validity": 3600,
    "refresh_token_validity": 86400
  }'
```

### 4.2 兼容 sid

```bash
curl -X POST "http://localhost:7170/oauth/" \
  -H "Content-Type: application/json" \
  -d '{
    "sid": "oauth-client-register",
    "param": {
      "client_name": "oauth-test-client",
      "description": "current oauth test client",
      "grant_type": "client_credentials,refresh_token",
      "scope": "read",
      "access_token_validity": 3600,
      "refresh_token_validity": 86400
    }
  }'
```

期望：

- 返回：
  - `registered_client_db_id`
  - `client_id`
  - `client_secret`
  - `client_secret_expires_at`
- `client_secret` 只会明文返回这一次

## 5. Token

### 5.1 client_credentials with Basic

先准备：

- `<client_id>`
- `<client_secret>`
- `<basic>` = `base64(client_id:client_secret)`

```bash
curl -X POST "http://localhost:7170/oauth/token" \
  -H "Authorization: Basic <basic>" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data "grant_type=client_credentials&scope=read"
```

### 5.2 client_credentials with body

```bash
curl -X POST "http://localhost:7170/oauth/token" \
  -H "Content-Type: application/json" \
  -d '{
    "grant_type": "client_credentials",
    "client_id": "<client_id>",
    "client_secret": "<client_secret>",
    "scope": "read"
  }'
```

### 5.3 refresh_token

```bash
curl -X POST "http://localhost:7170/oauth/token" \
  -H "Authorization: Basic <basic>" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data "grant_type=refresh_token&refresh_token=<refresh_token>"
```

- refresh_token exchange still requires `Authorization: Basic <basic>` or `client_id` / `client_secret`

### 5.4 兼容 sid

```bash
curl -X POST "http://localhost:7170/oauth/" \
  -H "Content-Type: application/json" \
  -H "Authorization: Basic <basic>" \
  -d '{
    "sid": "oauth-token",
    "param": {
      "grant_type": "client_credentials"
    }
  }'
```

期望：

- 返回：
  - `token_type = Bearer`
  - `access_token`
  - `access_token_expires_at`
  - `refresh_token`
  - `refresh_token_expires_at`
  - `scope`
  - `registered_client_db_id`
  - `client_id`

## 6. Token 行为验证

### 6.1 JWT claim

拿到 `access_token` 后自行解码 JWT，期望：

- `iss = http://localhost:7170/oauth`
- `aud` 包含 `http://localhost:7170/mcp`
- 包含：
  - `jti`
  - `client_id`
  - `client_db_id`
  - `scope`

### 6.2 refresh 后旧 token 行为

当前版本行为是：

- 旧 `refresh_token` 立刻失效
- 旧 `access_token` 继续可用到自然过期

验证顺序：

1. 用 `client_credentials` 拿第一组 token
2. 用 `refresh_token` 刷新拿第二组 token
3. 再分别验证：
   - 旧 `refresh_token` 不可再用
   - 旧 `access_token` 在过期前仍可调用受保护接口
   - 新 `access_token` 正常可用

## 7. Client Management

以下接口都需要：

```http
Authorization: Bearer <access_token>
```

### 7.1 Get Client

```bash
curl -X GET "http://localhost:7170/oauth/client" \
  -H "Authorization: Bearer <access_token>"
```

### 7.2 Update Client

```bash
curl -X POST "http://localhost:7170/oauth/client/update" \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "oauth-test-client-v2",
    "description": "updated by test",
    "scope": "read",
    "redirect_uri": "http://localhost/callback",
    "access_token_validity": 7200,
    "refresh_token_validity": 172800
  }'
```

### 7.3 Rotate Secret

```bash
curl -X POST "http://localhost:7170/oauth/client/rotate-secret" \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{}'
```

期望：

- 返回：
  - `client_secret`
  - `client_secret_expires_at`
  - `previous_secret_expires_at`
  - `secret_overlap_seconds`

### 7.4 Revoke Token

撤销 access token：

```bash
curl -X POST "http://localhost:7170/oauth/revoke" \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{
    "access_token": "<access_token>"
  }'
```

撤销 refresh token：

```bash
curl -X POST "http://localhost:7170/oauth/revoke" \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "<refresh_token>"
  }'
```

### 7.5 Revoke Client

```bash
curl -X POST "http://localhost:7170/oauth/client/revoke" \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{}'
```

期望：

- client 状态变为 revoked
- secret 状态变为 revoked
- active token 被撤销

## 8. Admin Rotate Secret

### 8.1 标准 path

```bash
curl -X POST "http://localhost:7170/oauth/admin/rotate-secret" \
  -H "Content-Type: application/json" \
  -d '{
    "login_id": "your login id",
    "password": "your password",
    "client_id": "your client id"
  }'
```

### 8.2 兼容 sid

```bash
curl -X POST "http://localhost:7170/oauth/" \
  -H "Content-Type: application/json" \
  -d '{
    "sid": "oauth-admin-rotate-secret",
    "param": {
      "login_id": "your login id",
      "password": "your password",
      "client_id": "your client id"
    }
  }'
```

期望：

- 返回新的 `client_secret`
- 返回 `rotated_by_login_id`

## 9. MCP Smoke Test

当前默认 MCP transport 是 SSE，所以先测这两个：

### 9.1 无 token

```bash
curl -s -D - "http://localhost:7170/mcp/sse" -o NUL
```

期望：

- 返回 `401`

### 9.2 带 Bearer token

```bash
curl -s -D - "http://localhost:7170/mcp/sse" \
  -H "Authorization: Bearer <access_token>" \
  -o NUL
```

期望：

- 不再是缺 token 的 `401`
- 如果 transport 已正常启动，应看到 SSE 或连接建立行为

## 10. 建议测试顺序

1. `/.well-known/oauth-protected-resource/mcp`
2. `/.well-known/oauth-authorization-server/oauth`
3. `GET /oauth/jwks`
4. `POST /oauth/register`
5. `POST /oauth/token` with `client_credentials`
6. `GET /oauth/client`
7. `POST /oauth/client/update`
8. `POST /oauth/token` with `refresh_token`
9. `POST /oauth/client/rotate-secret`
10. old/new secret token exchange
11. `POST /oauth/revoke`
12. `POST /oauth/client/revoke`
13. `POST /oauth/admin/rotate-secret`
14. `GET /mcp/sse`

## 11. 说明

- 当前标准 path 实际是由 [OAuthRouterServlet.java](/d:/dp/git.maven/mcp-server/McpServer/src.mcp/mcp/web/OAuthRouterServlet.java) 适配到原来的 `sid` service
- 旧 `/oauth/` + `sid` 仍可用
- 当前默认 MCP transport 仍是 SSE；如果要测 `/mcp/stream` 或 `/mcp/stateless`，需要先切换 [mcp.spm.xml](/d:/dp/git.maven/mcp-server/McpServer/conf/sys/mcp.spm.xml) 里的 active transport alias
