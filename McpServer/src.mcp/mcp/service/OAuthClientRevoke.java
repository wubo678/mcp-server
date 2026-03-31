package mcp.service;

import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;

import mcp.server.McpKY;
import mcp.service.oauth.OAuthAuthorizationService;
import mcp.support.McpAUL;
import mcp.support.Auth;
import webview.server.ac.PA;
import webview.support.AUL;

public class OAuthClientRevoke extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());

    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-client-revoke", arg.optJSONObject(PA.PARAM)));
        HttpServletRequest request = (HttpServletRequest) objs[0];
        return revokeClient(arg.getJSONObject(PA.PARAM), request);
    }

    private JSONObject revokeClient(JSONObject param, HttpServletRequest request) throws Exception {
        Auth auth = auth();
        auth.requireAuthorization(request, param);
        Map<String, Object> client = loadActiveClient(managedClientId(request, param));
        List<Map<String, Object>> secrets = getClientRepository().loadSecrets(auth.intValue(client, "client_db_id"));
        List<Map<String, Object>> activeTokens = loadActiveTokensByClient(auth.intValue(client, "client_db_id"));
        String updatedBy = actor(request, param);
        String nowDb = auth.dbTimestamp(Instant.now());
        int revokedTokens = tx(new Work<Integer>() {
            public Integer run() throws Exception {
                JSONObject clientUpdate = versionedData(client, "client_db_id");
                auth.putData(clientUpdate, "status", Integer.valueOf(McpKY.CLIENT_STATUS_REVOKED));
                AUL.setSysInfoToData(clientUpdate, new Date(), true, updatedBy);
                getClientMerge().update(clientUpdate);

                for (Map<String, Object> secret : secrets) {
                    JSONObject secretUpdate = versionedData(secret, "secrets_db_id");
                    auth.putData(secretUpdate, "status", Integer.valueOf(McpKY.SECRET_STATUS_REVOKED));
                    auth.putData(secretUpdate, "expires_at", nowDb);
                    AUL.setSysInfoToData(secretUpdate, new Date(), true, updatedBy);
                    getClientSecretMerge().update(secretUpdate);
                }

                int count = 0;
                for (Map<String, Object> token : activeTokens) {
                    OAuth2Authorization authorization = getAuthorizationService().findById(String.valueOf(token.get("token_db_id")));
                    if (authorization != null) {
                        OAuth2Authorization revokeAuthorization = OAuth2Authorization.from(authorization)
                                .attribute(OAuthAuthorizationService.ATTR_ACTOR, updatedBy)
                                .attribute(OAuthAuthorizationService.ATTR_ACCESS_STATUS, Integer.valueOf(McpKY.ACCESS_TOKEN_STATUS_REVOKED))
                                .build();
                        getAuthorizationService().remove(revokeAuthorization);
                        count++;
                    }
                }
                return Integer.valueOf(count);
            }
        }).intValue();

        JSONObject json = new JSONObject();
        json.put("registered_client_db_id", String.valueOf(client.get("client_db_id")));
        json.put("client_id", auth.stringValue(client, "client_id"));
        json.put("status", McpKY.CLIENT_STATUS_REVOKED);
        json.put("revoked_tokens", revokedTokens);
        McpAUL.attachAuthorization(json, request);
        logger.warn("Revoked OAuth client clientId=" + auth.stringValue(client, "client_id")
                + " clientDBId=" + auth.intValue(client, "client_db_id")
                + " revokedTokens=" + revokedTokens);
        return json;
    }

    private List<Map<String, Object>> loadActiveTokensByClient(int clientDBId) throws Exception {
        return queryRows(getTokenQuery(), "client_db_id", Integer.valueOf(clientDBId), "access_status", Integer.valueOf(McpKY.ACCESS_TOKEN_STATUS_ACTIVE));
    }
}
