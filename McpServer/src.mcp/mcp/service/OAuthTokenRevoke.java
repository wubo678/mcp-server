package mcp.service;

import java.util.LinkedHashMap;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;

import mcp.service.oauth.OAuthAuthorizationService;
import mcp.support.McpAUL;
import mcp.support.Auth;
import webview.server.ac.PA;

public class OAuthTokenRevoke extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());
    
    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-token-revoke", arg.optJSONObject(PA.PARAM)));
        HttpServletRequest request = (HttpServletRequest) objs[0];
        return revokeToken(arg.getJSONObject(PA.PARAM), request);
    }

    private JSONObject revokeToken(JSONObject param, HttpServletRequest request) throws Exception {
        Auth auth = auth();
        auth.requireAuthorization(request, param);
        Map<String, Object> client = loadActiveClient(managedClientId(request, param));
        Map<String, OAuth2Authorization> targets = new LinkedHashMap<String, OAuth2Authorization>();
        String accessToken = auth.value(param, "access_token");
        String refreshToken = auth.value(param, "refresh_token");
        if (auth.hasText(accessToken)) {
            getJwtAccessTokenService().validate(accessToken);
            addToken(targets, getAuthorizationService().findByToken(accessToken, OAuth2TokenType.ACCESS_TOKEN), client);
        }
        if (auth.hasText(refreshToken)) {
            addToken(targets, getAuthorizationService().findByToken(refreshToken, OAuth2TokenType.REFRESH_TOKEN), client);
        }
        Integer tokenDBId = McpAUL.getAuthorizationTokenDBId(request);
        if (!auth.hasText(accessToken) && !auth.hasText(refreshToken) && tokenDBId != null) {
            addToken(targets, getAuthorizationService().findById(String.valueOf(tokenDBId)), client);
        }

        String updatedBy = actor(request, param);
        int revoked = tx(new Work<Integer>() {
            public Integer run() throws Exception {
                int count = 0;
                for (OAuth2Authorization authorization : targets.values()) {
                    OAuth2Authorization revokeAuthorization = OAuth2Authorization.from(authorization)
                            .attribute(OAuthAuthorizationService.ATTR_ACTOR, updatedBy)
                            .attribute(OAuthAuthorizationService.ATTR_ACCESS_STATUS, Integer.valueOf(mcp.server.McpKY.ACCESS_TOKEN_STATUS_REVOKED))
                            .build();
                    getAuthorizationService().remove(revokeAuthorization);
                    count++;
                }
                return Integer.valueOf(count);
            }
        }).intValue();

        JSONObject json = new JSONObject();
        json.put("registered_client_db_id", String.valueOf(client.get("client_db_id")));
        json.put("client_id", auth.stringValue(client, "client_id"));
        json.put("revoked_tokens", revoked);
        logger.warn("Revoked OAuth tokens clientId=" + auth.stringValue(client, "client_id")
                + " clientDBId=" + auth.intValue(client, "client_db_id")
                + " revokedTokens=" + revoked);
        return json;
    }

    private void addToken(Map<String, OAuth2Authorization> targets, OAuth2Authorization authorization, Map<String, Object> client) {
        if (authorization == null) {
            return;
        }
        Integer clientDBId = (Integer) authorization.getAttribute(OAuthAuthorizationService.ATTR_CLIENT_DB_ID);
        if (clientDBId == null) {
            return;
        }
        if (clientDBId.intValue() != ((Number) client.get("client_db_id")).intValue()) {
            return;
        }
        String tokenDBId = authorization.getId();
        if (tokenDBId == null) {
            tokenDBId = String.valueOf(authorization.getAttribute(OAuthAuthorizationService.ATTR_TOKEN_DB_ID));
        }
        targets.put(tokenDBId, authorization);
    }
}
