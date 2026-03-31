package mcp.service.oauth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import mcp.server.McpKY;
import webview.server.ac.PA;
import webview.server.db.DBMerge;
import webview.server.db.DBQuery;
import webview.support.AUL;

public class OAuthAuthorizationService implements OAuth2AuthorizationService {

    private Logger logger = Logger.getLogger(getClass());

    public static final String ATTR_ACCESS_STATUS = "mcp.oauth.token.accessStatus";
    public static final String ATTR_ACTOR = "mcp.oauth.token.actor";
    public static final String ATTR_LAST_USED_TIME = "mcp.oauth.token.lastUsedTime";
    public static final String ATTR_ACCESS_TOKEN_HASH = "mcp.oauth.token.accessTokenHash";
    public static final String ATTR_REFRESH_TOKEN_HASH = "mcp.oauth.token.refreshTokenHash";
    public static final String ATTR_TOKEN_DB_ID = "mcp.oauth.token.tokenDBId";
    public static final String ATTR_TOKEN_GROUP_ID = "mcp.oauth.token.tokenGroupId";
    public static final String ATTR_PARENT_TOKEN_DB_ID = "mcp.oauth.token.parentTokenDBId";
    public static final String ATTR_CLIENT_DB_ID = "mcp.oauth.token.clientDBId";
    public static final String ATTR_KEY_DB_ID = "mcp.oauth.token.keyDBId";
    public static final String ATTR_REFRESH_STATUS = "mcp.oauth.token.refreshStatus";

    private ClientRepository clientRepository = null;
    private JwtAccessTokenService jwtAccessTokenService = null;
    private DBQuery tokenQuery = null;
    private DBMerge tokenMerge = null;
    private DBQuery clientQuery = null;
    private DBMerge clientMerge = null;
    private String createdByDefault = "oauth-system";

    @SuppressWarnings("null")
    public void save(OAuth2Authorization authorization) {
        try {
            Map<String, Object> existing = loadTokenRowById(authorization.getId());
            boolean newAuthorization = existing == null;
            JSONObject data = existing == null ? new JSONObject() : versionedData(existing, "token_db_id");
            String lastUsedTime = stringAttribute(authorization, ATTR_LAST_USED_TIME);
            if (!hasText(lastUsedTime)) {
                lastUsedTime = dbTimestamp(Instant.now());
            }
            String actor = hasText(stringAttribute(authorization, ATTR_ACTOR)) ? stringAttribute(authorization, ATTR_ACTOR) : createdByDefault;

            putData(data, "token_group_id", resolveTokenGroupId(authorization, existing));
            putData(data, "parent_token_db_id", resolveParentTokenDBId(authorization, existing));
            putData(data, "access_token_hash", resolveTokenHash(authorization, true));
            putData(data, "refresh_token_hash", resolveTokenHash(authorization, false));
            putData(data, "scope", join(authorization.getAuthorizedScopes()));
            putData(data, "access_expires_at", timestampText(authorization.getAccessToken() == null ? null : authorization.getAccessToken().getToken().getExpiresAt()));
            putData(data, "refresh_expires_at", timestampText(authorization.getRefreshToken() == null ? null : authorization.getRefreshToken().getToken().getExpiresAt()));
            putData(data, "last_used_time", lastUsedTime);
            putData(data, "access_status", Integer.valueOf(resolveAccessStatus(authorization, existing)));
            putData(data, "refresh_status", Integer.valueOf(resolveRefreshStatus(authorization, existing)));
            putData(data, "client_db_id", Integer.valueOf(resolveClientDBId(authorization)));
            putData(data, "key_db_id", Integer.valueOf(resolveKeyDBId(authorization, existing)));
            AUL.setSysInfoToData(data, new Date(), existing != null, actor);

            if (existing == null) {
                tokenMerge.insert(data);
            } else {
                tokenMerge.update(data);
            }
            logger.info((newAuthorization ? "Saved" : "Updated") + " OAuth authorization"
                    + " authorizationId=" + authorization.getId()
                    + " tokenGroupId=" + data.opt("token_group_id")
                    + " parentTokenDBId=" + data.opt("parent_token_db_id")
                    + " clientDBId=" + data.opt("client_db_id")
                    + " keyDBId=" + data.opt("key_db_id")
                    + " accessStatus=" + data.opt("access_status")
                    + " refreshStatus=" + data.opt("refresh_status"));
        } catch (Exception e) {
            logger.error("Failed to save OAuth authorization authorizationId=" + authorization.getId(), e);
            throw new IllegalStateException("Failed to save OAuth2Authorization.", e);
        }
    }

    public void remove(OAuth2Authorization authorization) {
        try {
            Map<String, Object> existing = loadTokenRowById(resolveTokenDBId(authorization));
            if (existing == null) {
                return;
            }
            JSONObject update = versionedData(existing, "token_db_id");
            putData(update, "access_status", Integer.valueOf(McpKY.ACCESS_TOKEN_STATUS_REVOKED));
            putData(update, "refresh_status", Integer.valueOf(McpKY.REFRESH_TOKEN_STATUS_REVOKED));
            String actor = hasText(stringAttribute(authorization, ATTR_ACTOR)) ? stringAttribute(authorization, ATTR_ACTOR) : createdByDefault;
            AUL.setSysInfoToData(update, new Date(), true, actor);
            tokenMerge.update(update);
            logger.warn("Revoked OAuth authorization tokenDBId=" + existing.get("token_db_id")
                    + " clientDBId=" + existing.get("client_db_id")
                    + " actor=" + actor);
        } catch (Exception e) {
            logger.error("Failed to revoke OAuth authorization authorizationId=" + authorization.getId(), e);
            throw new IllegalStateException("Failed to revoke OAuth2Authorization.", e);
        }
    }

    public OAuth2Authorization findById(String id) {
        try {
            Map<String, Object> row = loadTokenRowById(id);
            return row == null ? null : buildAuthorization(row, null, null);
        } catch (Exception e) {
            logger.error("Failed to load OAuth authorization by id id=" + id, e);
            throw new IllegalStateException("Failed to load authorization by id.", e);
        }
    }

    @SuppressWarnings("null")
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        try {
            if (!hasText(token)) {
                return null;
            }
            if (tokenType == null) {
                OAuth2Authorization authorization = findByToken(token, OAuth2TokenType.ACCESS_TOKEN);
                return authorization != null ? authorization : findByToken(token, OAuth2TokenType.REFRESH_TOKEN);
            }
            String whereKey = OAuth2TokenType.REFRESH_TOKEN.equals(tokenType) ? "refresh_token_hash" : "access_token_hash";
            Map<String, Object> row = firstOrNull(queryRows(tokenQuery, whereKey, hashToken(token)));
            return row == null ? null : buildAuthorization(row, token, tokenType);
        } catch (Exception e) {
            logger.error("Failed to load OAuth authorization by token type=" + tokenType, e);
            throw new IllegalStateException("Failed to load authorization by token.", e);
        }
    }

    public void touchClient(String registeredClientId, String lastUsedTime, String updatedBy) {
        try {
            if (!hasText(registeredClientId) || !registeredClientId.trim().matches("\\d+")) {
                return;
            }
            Map<String, Object> client = firstOrNull(queryRows(clientQuery, "client_db_id", Integer.valueOf(Integer.parseInt(registeredClientId.trim()))));
            if (client == null) {
                return;
            }
            JSONObject data = versionedData(client, "client_db_id");
            putData(data, "last_used_time", lastUsedTime);
            AUL.setSysInfoToData(data, new Date(), true, hasText(updatedBy) ? updatedBy : createdByDefault);
            clientMerge.update(data);
        } catch (Exception e) {
            logger.error("Failed to update OAuth client usage time registeredClientId=" + registeredClientId, e);
            throw new IllegalStateException("Failed to update client usage time.", e);
        }
    }

    public void consumeRefreshToken(OAuth2Authorization authorization, String lastUsedTime, String updatedBy) {
        try {
            Map<String, Object> existing = loadTokenRowById(resolveTokenDBId(authorization));
            if (existing == null) {
                return;
            }
            String actor = hasText(updatedBy) ? updatedBy : createdByDefault;
            JSONObject update = versionedData(existing, "token_db_id");
            putData(update, "last_used_time", lastUsedTime);
            putData(update, "access_status", Integer.valueOf(McpKY.ACCESS_TOKEN_STATUS_ACTIVE));
            putData(update, "refresh_status", Integer.valueOf(McpKY.REFRESH_TOKEN_STATUS_CONSUMED));
            AUL.setSysInfoToData(update, new Date(), true, actor);
            tokenMerge.update(update);
            logger.info("Consumed OAuth refresh token tokenDBId=" + existing.get("token_db_id")
                    + " clientDBId=" + existing.get("client_db_id")
                    + " tokenGroupId=" + stringValue(existing, "token_group_id")
                    + " accessTokenRemainsActive=true");
        } catch (Exception e) {
            logger.error("Failed to consume OAuth refresh token authorizationId=" + authorization.getId(), e);
            throw new IllegalStateException("Failed to consume refresh token.", e);
        }
    }

    public boolean handleRefreshTokenReplay(OAuth2Authorization authorization, String lastUsedTime, String updatedBy) {
        try {
            Map<String, Object> existing = loadTokenRowById(resolveTokenDBId(authorization));
            if (existing == null) {
                return false;
            }
            int refreshStatus = intValue(existing, "refresh_status", McpKY.REFRESH_TOKEN_STATUS_ACTIVE);
            if (refreshStatus != McpKY.REFRESH_TOKEN_STATUS_CONSUMED) {
                return false;
            }

            String tokenGroupId = stringValue(existing, "token_group_id");
            String actor = hasText(updatedBy) ? updatedBy : createdByDefault;
            int replayedTokenDBId = intValue(existing, "token_db_id");
            List<Map<String, Object>> familyRows = loadTokenGroupRows(tokenGroupId, replayedTokenDBId);
            int revokedRows = 0;
            for (Map<String, Object> row : familyRows) {
                if (row == null) {
                    continue;
                }
                JSONObject update = versionedData(row, "token_db_id");
                putData(update, "access_status", Integer.valueOf(McpKY.ACCESS_TOKEN_STATUS_REVOKED));
                putData(update, "last_used_time", lastUsedTime);
                int currentRefreshStatus = intValue(row, "refresh_status", McpKY.REFRESH_TOKEN_STATUS_ACTIVE);
                if (intValue(row, "token_db_id") == replayedTokenDBId) {
                    putData(update, "refresh_status", Integer.valueOf(McpKY.REFRESH_TOKEN_STATUS_REPLAYED));
                } else if (currentRefreshStatus == McpKY.REFRESH_TOKEN_STATUS_ACTIVE) {
                    putData(update, "refresh_status", Integer.valueOf(McpKY.REFRESH_TOKEN_STATUS_REVOKED));
                }
                AUL.setSysInfoToData(update, new Date(), true, actor);
                tokenMerge.update(update);
                revokedRows++;
            }

            logger.error("Detected OAuth refresh token replay"
                    + " tokenGroupId=" + tokenGroupId
                    + " replayedTokenDBId=" + replayedTokenDBId
                    + " revokedRows=" + revokedRows
                    + " actor=" + actor);
            return true;
        } catch (Exception e) {
            logger.error("Failed to handle OAuth refresh token replay authorizationId=" + authorization.getId(), e);
            throw new IllegalStateException("Failed to handle refresh token replay.", e);
        }
    }

    private OAuth2Authorization buildAuthorization(Map<String, Object> row, String requestedToken, OAuth2TokenType requestedTokenType) throws Exception {
        int clientDBId = intValue(row, "client_db_id");
        RegisteredClient registeredClient = clientRepository.findById(String.valueOf(clientDBId));
        if (registeredClient == null) {
            return null;
        }

        int accessStatus = intValue(row, "access_status");
        int refreshStatus = intValue(row, "refresh_status", McpKY.REFRESH_TOKEN_STATUS_ACTIVE);
        Set<String> scopes = split(stringValue(row, "scope"));
        Instant issuedAt = toInstant(row.get("created"));
        Instant accessExpiresAt = toInstant(row.get("access_expires_at"));
        Instant refreshExpiresAt = toInstant(row.get("refresh_expires_at"));
        String accessTokenValue = OAuth2TokenType.ACCESS_TOKEN.equals(requestedTokenType) && hasText(requestedToken)
                ? requestedToken
                : stringValue(row, "access_token_hash");
        String refreshTokenValue = OAuth2TokenType.REFRESH_TOKEN.equals(requestedTokenType) && hasText(requestedToken)
                ? requestedToken
                : stringValue(row, "refresh_token_hash");

        OAuth2Authorization.Builder builder = OAuth2Authorization.withRegisteredClient(registeredClient)
                .id(String.valueOf(row.get("token_db_id")))
                .principalName(registeredClient.getClientId())
                .authorizationGrantType(resolveGrantType(requestedTokenType))
                .authorizedScopes(scopes)
                .attribute(ATTR_ACCESS_STATUS, Integer.valueOf(accessStatus))
                .attribute(ATTR_TOKEN_DB_ID, Integer.valueOf(intValue(row, "token_db_id")))
                .attribute(ATTR_REFRESH_STATUS, Integer.valueOf(refreshStatus))
                .attribute(ATTR_CLIENT_DB_ID, Integer.valueOf(clientDBId))
                .attribute(ATTR_KEY_DB_ID, Integer.valueOf(intValue(row, "key_db_id")))
                .attribute(ATTR_ACCESS_TOKEN_HASH, stringValue(row, "access_token_hash"));
        if (hasText(stringValue(row, "token_group_id"))) {
            builder.attribute(ATTR_TOKEN_GROUP_ID, stringValue(row, "token_group_id"));
        }
        if (row.get("parent_token_db_id") != null) {
            builder.attribute(ATTR_PARENT_TOKEN_DB_ID, Integer.valueOf(intValue(row, "parent_token_db_id")));
        }
        if (hasText(stringValue(row, "refresh_token_hash"))) {
            builder.attribute(ATTR_REFRESH_TOKEN_HASH, stringValue(row, "refresh_token_hash"));
        }
        if (hasText(stringValue(row, "last_used_time"))) {
            builder.attribute(ATTR_LAST_USED_TIME, stringValue(row, "last_used_time"));
        }

        if (hasText(accessTokenValue) && accessExpiresAt != null) {
            builder.token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, accessTokenValue, issuedAt, accessExpiresAt, scopes), metadata -> {
                if (accessStatus != McpKY.ACCESS_TOKEN_STATUS_ACTIVE) {
                    metadata.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, Boolean.TRUE);
                }
            });
        }
        if (hasText(refreshTokenValue) && refreshExpiresAt != null) {
            builder.token(new OAuth2RefreshToken(refreshTokenValue, issuedAt, refreshExpiresAt), metadata -> {
                if (accessStatus != McpKY.ACCESS_TOKEN_STATUS_ACTIVE || refreshStatus != McpKY.REFRESH_TOKEN_STATUS_ACTIVE) {
                    metadata.put(OAuth2Authorization.Token.INVALIDATED_METADATA_NAME, Boolean.TRUE);
                }
            });
        }

        return builder.build();
    }

    private Map<String, Object> loadTokenRowById(String id) throws Exception {
        if (!hasText(id) || !id.trim().matches("\\d+")) {
            return null;
        }
        return firstOrNull(queryRows(tokenQuery, "token_db_id", Integer.valueOf(Integer.parseInt(id.trim()))));
    }

    private List<Map<String, Object>> loadTokenGroupRows(String tokenGroupId, int tokenDBId) throws Exception {
        if (hasText(tokenGroupId)) {
            return queryRows(tokenQuery, "token_group_id", tokenGroupId);
        }
        return queryRows(tokenQuery, "token_db_id", Integer.valueOf(tokenDBId));
    }

    private int resolveAccessStatus(OAuth2Authorization authorization, Map<String, Object> existing) {
        Object attribute = authorization.getAttribute(ATTR_ACCESS_STATUS);
        if (attribute instanceof Number) {
            return ((Number) attribute).intValue();
        }
        if (attribute != null && String.valueOf(attribute).trim().matches("\\d+")) {
            return Integer.parseInt(String.valueOf(attribute).trim());
        }
        OAuth2Authorization.Token<OAuth2AccessToken> accessToken = authorization.getAccessToken();
        OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken = authorization.getRefreshToken();
        if ((accessToken != null && accessToken.isInvalidated()) || (refreshToken != null && refreshToken.isInvalidated())) {
            return McpKY.ACCESS_TOKEN_STATUS_REVOKED;
        }
        return existing == null ? McpKY.ACCESS_TOKEN_STATUS_ACTIVE : intValue(existing, "access_status");
    }

    private int resolveRefreshStatus(OAuth2Authorization authorization, Map<String, Object> existing) {
        Object attribute = authorization.getAttribute(ATTR_REFRESH_STATUS);
        if (attribute instanceof Number) {
            return ((Number) attribute).intValue();
        }
        if (attribute != null && String.valueOf(attribute).trim().matches("\\d+")) {
            return Integer.parseInt(String.valueOf(attribute).trim());
        }
        OAuth2Authorization.Token<OAuth2RefreshToken> refreshToken = authorization.getRefreshToken();
        if (refreshToken == null || refreshToken.isInvalidated()) {
            return McpKY.REFRESH_TOKEN_STATUS_REVOKED;
        }
        return existing == null ? McpKY.REFRESH_TOKEN_STATUS_ACTIVE : intValue(existing, "refresh_status", McpKY.REFRESH_TOKEN_STATUS_ACTIVE);
    }

    private int resolveClientDBId(OAuth2Authorization authorization) {
        Object attribute = authorization.getAttribute(ATTR_CLIENT_DB_ID);
        if (attribute instanceof Number) {
            return ((Number) attribute).intValue();
        }
        if (hasText(authorization.getRegisteredClientId())) {
            return Integer.parseInt(authorization.getRegisteredClientId());
        }
        throw new IllegalArgumentException("registeredClientId is required.");
    }

    private String resolveTokenGroupId(OAuth2Authorization authorization, Map<String, Object> existing) {
        String attribute = stringAttribute(authorization, ATTR_TOKEN_GROUP_ID);
        if (hasText(attribute)) {
            return attribute;
        }
        if (existing != null && hasText(stringValue(existing, "token_group_id"))) {
            return stringValue(existing, "token_group_id");
        }
        return java.util.UUID.randomUUID().toString();
    }

    private Integer resolveParentTokenDBId(OAuth2Authorization authorization, Map<String, Object> existing) {
        Object attribute = authorization.getAttribute(ATTR_PARENT_TOKEN_DB_ID);
        if (attribute instanceof Number) {
            return Integer.valueOf(((Number) attribute).intValue());
        }
        if (attribute != null && String.valueOf(attribute).trim().matches("\\d+")) {
            return Integer.valueOf(Integer.parseInt(String.valueOf(attribute).trim()));
        }
        if (existing != null && existing.get("parent_token_db_id") != null) {
            return Integer.valueOf(intValue(existing, "parent_token_db_id"));
        }
        return null;
    }

    private int resolveKeyDBId(OAuth2Authorization authorization, Map<String, Object> existing) throws Exception {
        Object attribute = authorization.getAttribute(ATTR_KEY_DB_ID);
        if (attribute instanceof Number) {
            return ((Number) attribute).intValue();
        }
        if (attribute != null && String.valueOf(attribute).trim().matches("\\d+")) {
            return Integer.parseInt(String.valueOf(attribute).trim());
        }
        if (existing != null) {
            return intValue(existing, "key_db_id");
        }
        if (jwtAccessTokenService == null) {
            throw new IllegalStateException("jwtAccessTokenService is required.");
        }
        return jwtAccessTokenService.getSigningKeyDBId();
    }

    private String resolveTokenHash(OAuth2Authorization authorization, boolean accessToken) throws Exception {
        String attribute = stringAttribute(authorization, accessToken ? ATTR_ACCESS_TOKEN_HASH : ATTR_REFRESH_TOKEN_HASH);
        if (hasText(attribute)) {
            return attribute;
        }
        if (accessToken) {
            OAuth2Authorization.Token<OAuth2AccessToken> token = authorization.getAccessToken();
            return token == null ? null : hashToken(token.getToken().getTokenValue());
        }
        OAuth2Authorization.Token<OAuth2RefreshToken> token = authorization.getRefreshToken();
        return token == null ? null : hashToken(token.getToken().getTokenValue());
    }

    private String resolveTokenDBId(OAuth2Authorization authorization) {
        if (hasText(authorization.getId()) && authorization.getId().matches("\\d+")) {
            return authorization.getId();
        }
        Object attribute = authorization.getAttribute(ATTR_TOKEN_DB_ID);
        return attribute == null ? null : String.valueOf(attribute);
    }

    private AuthorizationGrantType resolveGrantType(OAuth2TokenType tokenType) {
        return OAuth2TokenType.REFRESH_TOKEN.equals(tokenType) ? AuthorizationGrantType.REFRESH_TOKEN : AuthorizationGrantType.CLIENT_CREDENTIALS;
    }

    private List<Map<String, Object>> queryRows(DBQuery query, Object... values) throws Exception {
        JSONObject param = new JSONObject();
        JSONObject where = new JSONObject();
        for (int i = 0; i < values.length; i += 2) {
            Object value = values[i + 1];
            if (value != null) {
                where.put(String.valueOf(values[i]), value);
            }
        }
        if (where.length() > 0) {
            param.put(PA.WHERE, where);
        }
        return query.loadFromDB(param);
    }

    private Map<String, Object> firstOrNull(List<Map<String, Object>> rows) {
        return rows == null || rows.isEmpty() ? null : rows.get(0);
    }

    private JSONObject versionedData(Map<String, Object> row, String pkName) throws Exception {
        JSONObject data = new JSONObject();
        data.put(pkName, row.get(pkName));
        data.put("d_version", Integer.valueOf(((Number) row.get("d_version")).intValue()));
        return data;
    }

    private void putData(JSONObject data, String key, Object value) throws Exception {
        if (value != null) {
            data.put(key, value);
        }
    }

    private String stringAttribute(OAuth2Authorization authorization, String key) {
        Object value = authorization.getAttribute(key);
        return value == null ? null : String.valueOf(value);
    }

    private boolean hasText(String value) {
        return value != null && value.trim().length() > 0;
    }

    private String stringValue(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? null : String.valueOf(value);
    }

    private int intValue(Map<String, Object> row, String key) {
        return ((Number) row.get(key)).intValue();
    }

    private int intValue(Map<String, Object> row, String key, int defaultValue) {
        Object value = row.get(key);
        if (value == null) {
            return defaultValue;
        }
        return ((Number) value).intValue();
    }

    private String join(Set<String> values) {
        StringBuilder builder = new StringBuilder();
        for (String value : values) {
            if (builder.length() > 0) {
                builder.append(',');
            }
            builder.append(value);
        }
        return builder.toString();
    }

    private Set<String> split(String raw) {
        Set<String> values = new LinkedHashSet<String>();
        if (!hasText(raw)) {
            return values;
        }
        for (String token : raw.split("[,\\s]+")) {
            if (hasText(token)) {
                values.add(token.trim());
            }
        }
        return values;
    }

    private Timestamp timestamp(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Timestamp) {
            return (Timestamp) value;
        }
        if (value instanceof java.util.Date) {
            return new Timestamp(((java.util.Date) value).getTime());
        }
        return Timestamp.valueOf(String.valueOf(value));
    }

    private Instant toInstant(Object value) {
        Timestamp timestamp = timestamp(value);
        return timestamp == null ? Instant.now() : timestamp.toInstant();
    }

    private String timestampText(Instant instant) {
        return instant == null ? null : dbTimestamp(instant);
    }

    private String dbTimestamp(Instant instant) {
        return new SimpleDateFormat("yyyy/MM/dd HH:mm:ss.SSS").format(Date.from(instant));
    }

    private String hashToken(String token) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));
        StringBuilder builder = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            builder.append(String.format(Locale.ROOT, "%02x", Integer.valueOf(b & 0xff)));
        }
        return builder.toString();
    }

    public ClientRepository getClientRepository() {
        return clientRepository;
    }

    public void setClientRepository(ClientRepository clientRepository) {
        this.clientRepository = clientRepository;
    }

    public JwtAccessTokenService getJwtAccessTokenService() {
        return jwtAccessTokenService;
    }

    public void setJwtAccessTokenService(JwtAccessTokenService jwtAccessTokenService) {
        this.jwtAccessTokenService = jwtAccessTokenService;
    }

    public DBQuery getTokenQuery() {
        return tokenQuery;
    }

    public void setTokenQuery(DBQuery tokenQuery) {
        this.tokenQuery = tokenQuery;
    }

    public DBMerge getTokenMerge() {
        return tokenMerge;
    }

    public void setTokenMerge(DBMerge tokenMerge) {
        this.tokenMerge = tokenMerge;
    }

    public DBQuery getClientQuery() {
        return clientQuery;
    }

    public void setClientQuery(DBQuery clientQuery) {
        this.clientQuery = clientQuery;
    }

    public DBMerge getClientMerge() {
        return clientMerge;
    }

    public void setClientMerge(DBMerge clientMerge) {
        this.clientMerge = clientMerge;
    }

    public String getCreatedByDefault() {
        return createdByDefault;
    }

    public void setCreatedByDefault(String createdByDefault) {
        this.createdByDefault = createdByDefault;
    }
}
