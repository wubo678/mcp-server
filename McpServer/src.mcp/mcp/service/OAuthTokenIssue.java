package mcp.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import mcp.server.McpKY;
import mcp.server.ac.MAC;
import mcp.server.vo.McpClient;
import mcp.service.oauth.OAuthAuthorizationService;
import mcp.service.oauth.JwtAccessTokenService;
import mcp.support.McpAUL;
import mcp.support.Auth;
import webview.server.ac.PA;

public class OAuthTokenIssue extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());

    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-token", arg.optJSONObject(PA.PARAM)));
        HttpServletRequest request = (HttpServletRequest) objs[0];
        HttpServletResponse response = (HttpServletResponse) objs[1];
        return issueToken(arg.getJSONObject(PA.PARAM), request, response);
    }

    private JSONObject issueToken(JSONObject param, HttpServletRequest request, HttpServletResponse response) throws Exception {
        Auth auth = auth();
        String grantType = auth.normalizeGrantType(auth.required(param, "grant_type"));
        McpClient credentials = auth.resolveClientCredentials(request, param, true);
        auth.authenticateClientCredentials(credentials.getClientId(), credentials.getClientSecret(), request);
        Map<String, Object> client = loadActiveClient(McpAUL.getAuthorizationClientId(request));
        RegisteredClient registeredClient = loadRegisteredClient(auth.stringValue(client, "client_id"));
        ensureGrant(registeredClient, grantType);
        String scope = requestedScope(registeredClient, auth.value(param, "scope"), auth);
        logger.info("Processing token request grantType=" + grantType
                + " clientId=" + auth.stringValue(client, "client_id")
                + " clientDBId=" + auth.intValue(client, "client_db_id")
                + " scope=" + scope);
        JSONObject result = "refresh_token".equals(grantType)
                ? refreshToken(client, registeredClient, auth.required(param, "refresh_token"), scope, actor(request, param))
                : createToken(client, registeredClient, scope, actor(request, param));
        applySensitiveResponseHeaders(response);
        return result;
    }

    private JSONObject createToken(Map<String, Object> client, RegisteredClient registeredClient, String scope, String createdBy) throws Exception {
        Auth auth = auth();
        Instant now = Instant.now();
        String nowDb = auth.dbTimestamp(now);
        String tokenGroupId = newTokenGroupId(auth);
        Timestamp accessExpiresAt = Timestamp.from(now.plus(registeredClient.getTokenSettings().getAccessTokenTimeToLive()));
        JwtAccessTokenService.SignedAccessToken signedAccessToken = getJwtAccessTokenService().issueToken(
                registeredClient.getClientId(),
                Integer.parseInt(registeredClient.getId()),
                scope,
                now,
                accessExpiresAt.toInstant());
        String accessToken = signedAccessToken.getTokenValue();
        String refreshToken = auth.randomValue(getRefreshTokenPrefix(), getRandomTokenBytes());
        Timestamp refreshExpiresAt = Timestamp.from(now.plus(registeredClient.getTokenSettings().getRefreshTokenTimeToLive()));
        Set<String> scopes = auth.split(scope);

        tx(new Work<Void>() {
            public Void run() throws Exception {
                OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(registeredClient)
                        .principalName(registeredClient.getClientId())
                        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                        .authorizedScopes(scopes)
                        .token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, accessToken, now, accessExpiresAt.toInstant(), scopes))
                        .token(new OAuth2RefreshToken(refreshToken, now, refreshExpiresAt.toInstant()))
                        .attribute(OAuthAuthorizationService.ATTR_KEY_DB_ID, Integer.valueOf(signedAccessToken.getSigningKeyDBId()))
                        .attribute(OAuthAuthorizationService.ATTR_ACCESS_STATUS, Integer.valueOf(McpKY.ACCESS_TOKEN_STATUS_ACTIVE))
                        .attribute(OAuthAuthorizationService.ATTR_REFRESH_STATUS, Integer.valueOf(McpKY.REFRESH_TOKEN_STATUS_ACTIVE))
                        .attribute(OAuthAuthorizationService.ATTR_ACTOR, createdBy)
                        .attribute(OAuthAuthorizationService.ATTR_LAST_USED_TIME, nowDb)
                        .attribute(OAuthAuthorizationService.ATTR_TOKEN_GROUP_ID, tokenGroupId)
                        .attribute(OAuthAuthorizationService.ATTR_CLIENT_DB_ID, Integer.valueOf(Integer.parseInt(registeredClient.getId())))
                        .build();
                getAuthorizationService().save(authorization);
                getAuthorizationService().touchClient(registeredClient.getId(), nowDb, createdBy);
                return null;
            }
        });

        JSONObject json = new JSONObject();
        json.put("token_type", "Bearer");
        json.put("access_token", accessToken);
        json.put("expires_in", Math.toIntExact(registeredClient.getTokenSettings().getAccessTokenTimeToLive().getSeconds()));
        json.put("access_token_expires_at", auth.iso(accessExpiresAt));
        json.put("refresh_token", refreshToken);
        json.put("refresh_token_expires_in", Math.toIntExact(registeredClient.getTokenSettings().getRefreshTokenTimeToLive().getSeconds()));
        json.put("refresh_token_expires_at", auth.iso(refreshExpiresAt));
        json.put("scope", scope);
        json.put("registered_client_db_id", registeredClient.getId());
        json.put("client_id", registeredClient.getClientId());
        logger.info("Issued OAuth tokens clientId=" + registeredClient.getClientId()
                + " clientDBId=" + registeredClient.getId()
                + " signingKeyDBId=" + signedAccessToken.getSigningKeyDBId()
                + " accessExpiresAt=" + auth.iso(accessExpiresAt)
                + " refreshExpiresAt=" + auth.iso(refreshExpiresAt));
        return json;
    }

    @SuppressWarnings("null")
    private JSONObject refreshToken(Map<String, Object> client, RegisteredClient registeredClient, String refreshToken, String scope, String updatedBy) throws Exception {
        Auth auth = auth();
        Instant now = Instant.now();
        String nowDb = auth.dbTimestamp(now);
        OAuth2Authorization token = getAuthorizationService().findByToken(refreshToken, OAuth2TokenType.REFRESH_TOKEN);
        if (token == null || token.getRefreshToken() == null) {
            logger.warn("Refresh token rejected: token not found for clientId=" + registeredClient.getClientId());
            throw new Exception(MAC.msg("ERR-038"));
        }
        if (!registeredClient.getId().equals(token.getRegisteredClientId())) {
            logger.warn("Refresh token rejected: registered client mismatch requestedClientId="
                    + registeredClient.getId() + " tokenClientId=" + token.getRegisteredClientId());
            throw new Exception(MAC.msg("ERR-038"));
        }
        Integer refreshStatus = (Integer) token.getAttribute(OAuthAuthorizationService.ATTR_REFRESH_STATUS);
        if (refreshStatus != null && refreshStatus.intValue() == McpKY.REFRESH_TOKEN_STATUS_CONSUMED) {
            tx(new Work<Void>() {
                public Void run() throws Exception {
                    getAuthorizationService().handleRefreshTokenReplay(token, nowDb, updatedBy);
                    return null;
                }
            });
            logger.error("Refresh token replay detected and family revoked clientId=" + registeredClient.getClientId()
                    + " clientDBId=" + registeredClient.getId()
                    + " tokenGroupId=" + token.getAttribute(OAuthAuthorizationService.ATTR_TOKEN_GROUP_ID)
                    + " replayedTokenDBId=" + token.getAttribute(OAuthAuthorizationService.ATTR_TOKEN_DB_ID));
            throw new Exception(MAC.msg("ERR-038"));
        }
        if (!token.getRefreshToken().isActive()) {
            logger.warn("Refresh token rejected: inactive token clientId=" + registeredClient.getClientId());
            throw new Exception(MAC.msg("ERR-038"));
        }

        String effectiveScope = auth.hasText(scope) ? scope : auth.coalesce(joinScopes(token.getAuthorizedScopes(), auth), auth.stringValue(client, "scope"));
        Timestamp accessExpiresAt = Timestamp.from(now.plus(registeredClient.getTokenSettings().getAccessTokenTimeToLive()));
        JwtAccessTokenService.SignedAccessToken signedAccessToken = getJwtAccessTokenService().issueToken(
                registeredClient.getClientId(),
                Integer.parseInt(registeredClient.getId()),
                effectiveScope,
                now,
                accessExpiresAt.toInstant());
        String newAccessToken = signedAccessToken.getTokenValue();
        String newRefreshToken = auth.randomValue(getRefreshTokenPrefix(), getRandomTokenBytes());
        Timestamp newRefreshExpiresAt = Timestamp.from(now.plus(registeredClient.getTokenSettings().getRefreshTokenTimeToLive()));
        Set<String> scopes = auth.split(effectiveScope);
        String tokenGroupId = auth.coalesce((String) token.getAttribute(OAuthAuthorizationService.ATTR_TOKEN_GROUP_ID), newTokenGroupId(auth));
        Integer parentTokenDBId = (Integer) token.getAttribute(OAuthAuthorizationService.ATTR_TOKEN_DB_ID);

        tx(new Work<Void>() {
            public Void run() throws Exception {
                getAuthorizationService().consumeRefreshToken(token, nowDb, updatedBy);

                OAuth2Authorization newAuthorization = OAuth2Authorization.withRegisteredClient(registeredClient)
                        .principalName(registeredClient.getClientId())
                        .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                        .authorizedScopes(scopes)
                        .token(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, newAccessToken, now, accessExpiresAt.toInstant(), scopes))
                        .token(new OAuth2RefreshToken(newRefreshToken, now, newRefreshExpiresAt.toInstant()))
                        .attribute(OAuthAuthorizationService.ATTR_KEY_DB_ID, Integer.valueOf(signedAccessToken.getSigningKeyDBId()))
                        .attribute(OAuthAuthorizationService.ATTR_ACCESS_STATUS, Integer.valueOf(McpKY.ACCESS_TOKEN_STATUS_ACTIVE))
                        .attribute(OAuthAuthorizationService.ATTR_REFRESH_STATUS, Integer.valueOf(McpKY.REFRESH_TOKEN_STATUS_ACTIVE))
                        .attribute(OAuthAuthorizationService.ATTR_ACTOR, updatedBy)
                        .attribute(OAuthAuthorizationService.ATTR_LAST_USED_TIME, nowDb)
                        .attribute(OAuthAuthorizationService.ATTR_TOKEN_GROUP_ID, tokenGroupId)
                        .attribute(OAuthAuthorizationService.ATTR_PARENT_TOKEN_DB_ID, parentTokenDBId)
                        .attribute(OAuthAuthorizationService.ATTR_CLIENT_DB_ID, Integer.valueOf(Integer.parseInt(registeredClient.getId())))
                        .build();
                getAuthorizationService().save(newAuthorization);
                getAuthorizationService().touchClient(registeredClient.getId(), nowDb, updatedBy);
                return null;
            }
        });

        JSONObject json = new JSONObject();
        json.put("token_type", "Bearer");
        json.put("access_token", newAccessToken);
        json.put("expires_in", Math.toIntExact(registeredClient.getTokenSettings().getAccessTokenTimeToLive().getSeconds()));
        json.put("access_token_expires_at", auth.iso(accessExpiresAt));
        json.put("refresh_token", newRefreshToken);
        json.put("refresh_token_expires_in", Math.toIntExact(registeredClient.getTokenSettings().getRefreshTokenTimeToLive().getSeconds()));
        json.put("refresh_token_expires_at", auth.iso(newRefreshExpiresAt));
        json.put("scope", effectiveScope);
        json.put("registered_client_db_id", registeredClient.getId());
        json.put("client_id", registeredClient.getClientId());
        logger.info("Refreshed OAuth tokens clientId=" + registeredClient.getClientId()
                + " clientDBId=" + registeredClient.getId()
                + " tokenGroupId=" + tokenGroupId
                + " parentTokenDBId=" + parentTokenDBId
                + " signingKeyDBId=" + signedAccessToken.getSigningKeyDBId()
                + " accessExpiresAt=" + auth.iso(accessExpiresAt)
                + " refreshExpiresAt=" + auth.iso(newRefreshExpiresAt));
        return json;
    }

    private String newTokenGroupId(Auth auth) {
        return auth.randomValue("tf_", Math.max(16, getRandomTokenBytes() / 2));
    }

    private void ensureGrant(RegisteredClient registeredClient, String grantType) throws Exception {
        AuthorizationGrantType current = "refresh_token".equals(grantType) ? AuthorizationGrantType.REFRESH_TOKEN : AuthorizationGrantType.CLIENT_CREDENTIALS;
        if (!registeredClient.getAuthorizationGrantTypes().contains(current)) {
            throw new Exception(MAC.msg("ERR-037"));
        }
    }

    private String requestedScope(RegisteredClient registeredClient, String requestedScope, Auth auth) throws Exception {
        String allowedScope = auth.join(registeredClient.getScopes());
        if (!auth.hasText(requestedScope)) {
            return allowedScope;
        }
        Set<String> allowed = auth.split(allowedScope);
        Set<String> requested = auth.split(auth.normalizeScope(requestedScope));
        if (!allowed.containsAll(requested)) {
            throw new Exception(MAC.msg("ERR-041"));
        }
        return auth.join(requested);
    }

    private String joinScopes(Set<String> scopes, Auth auth) {
        return scopes == null || scopes.isEmpty() ? null : auth.join(scopes);
    }
}
