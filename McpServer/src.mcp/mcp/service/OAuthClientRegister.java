package mcp.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Date;

import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import mcp.server.McpKY;
import mcp.support.Auth;
import webview.server.ac.PA;
import webview.support.AUL;

public class OAuthClientRegister extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());

    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-client-register", arg.optJSONObject(PA.PARAM)));
        HttpServletResponse response = (HttpServletResponse) objs[1];
        return registerClient(arg.getJSONObject(PA.PARAM), response);
    }

    private JSONObject registerClient(JSONObject param, HttpServletResponse response) throws Exception {
        Auth auth = auth();
        String clientName = auth.required(param, "client_name");
        String description = auth.value(param, "description");
        String grantType = auth.normalizeGrantTypes(auth.coalesce(auth.value(param, "grant_type"), McpKY.DEFAULT_GRANT_TYPES));
        String scope = auth.normalizeScope(auth.coalesce(auth.value(param, "scope"), McpKY.DEFAULT_SCOPE));
        int accessValidity = auth.positiveSeconds(param.opt("access_token_validity"), auth.toSeconds(getAccessTokenValidityMillis()), "access_token_validity");
        int refreshValidity = auth.positiveSeconds(param.opt("refresh_token_validity"), auth.toSeconds(getRefreshTokenValidityMillis()), "refresh_token_validity");
        String createdBy = auth.actor(getCreatedByDefault(), null, param);

        String clientId = auth.randomValue(getClientIdPrefix(), 18);
        String clientSecret = auth.randomValue(getClientSecretPrefix(), getRandomTokenBytes());
        String secretHash = auth.encodeSecret(clientSecret);
        Instant now = Instant.now();
        Timestamp secretExpiresAt = Timestamp.from(now.plusMillis(getClientSecretValidityMillis()));

        RegisteredClient registeredClient = tx(new Work<RegisteredClient>() {
            public RegisteredClient run() throws Exception {
                JSONObject clientData = new JSONObject();
                auth.putData(clientData, "description", description);
                auth.putData(clientData, "client_id", clientId);
                auth.putData(clientData, "client_name", clientName);
                auth.putData(clientData, "grant_type", grantType);
                auth.putData(clientData, "scope", scope);
                auth.putData(clientData, "status", Integer.valueOf(McpKY.CLIENT_STATUS_ACTIVE));
                auth.putData(clientData, "access_token_validity", Integer.valueOf(accessValidity));
                auth.putData(clientData, "refresh_token_validity", Integer.valueOf(refreshValidity));
                AUL.setSysInfoToData(clientData, new Date(), false, createdBy);
                getClientMerge().insert(clientData);

                JSONObject secretData = new JSONObject();
                auth.putData(secretData, "client_secret_hash", secretHash);
                auth.putData(secretData, "expires_at", auth.dbTimestamp(secretExpiresAt.toInstant()));
                auth.putData(secretData, "status", Integer.valueOf(McpKY.SECRET_STATUS_ACTIVE));
                auth.putData(secretData, "secret_version", Integer.valueOf(1));
                auth.putData(secretData, "algorithm", getAlgorithm());
                auth.putData(secretData, "client_db_id", clientData.get("client_db_id"));
                AUL.setSysInfoToData(secretData, new Date(), false, createdBy);
                getClientSecretMerge().insert(secretData);

                return getClientRepository().findByClientId(clientId);
            }
        });

        JSONObject json = new JSONObject();
        json.put("registered_client_db_id", registeredClient.getId());
        json.put("client_id", clientId);
        json.put("client_secret", clientSecret);
        json.put("client_name", clientName);
        json.put("description", description == null ? JSONObject.NULL : description);
        json.put("grant_type", grantType);
        json.put("scope", scope);
        json.put("access_token_validity", accessValidity);
        json.put("refresh_token_validity", refreshValidity);
        json.put("client_secret_expires_at", auth.iso(secretExpiresAt));

        logger.info("Registered OAuth client clientId=" + clientId
                + " registeredClientDBId=" + registeredClient.getId()
                + " grantType=" + grantType
                + " scope=" + scope);
        applySensitiveResponseHeaders(response);
        return json;
    }
}

