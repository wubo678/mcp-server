package mcp.service;

import java.util.Date;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.apache.log4j.Logger;
import org.json.JSONObject;

import mcp.support.McpAUL;
import mcp.support.Auth;
import webview.server.ac.PA;
import webview.support.AUL;

public class OAuthClientUpdate extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());

    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-client-update", arg.optJSONObject(PA.PARAM)));
        HttpServletRequest request = (HttpServletRequest) objs[0];
        return updateClient(arg.getJSONObject(PA.PARAM), request);
    }

    private JSONObject updateClient(JSONObject param, HttpServletRequest request) throws Exception {
        Auth auth = auth();
        auth.requireAuthorization(request, param);
        Map<String, Object> client = loadActiveClient(managedClientId(request, param));

        String clientName = auth.value(param, "client_name");
        String description = param.has("description") ? auth.value(param, "description") : null;
        String grantType = auth.hasText(auth.value(param, "grant_type")) ? auth.normalizeGrantTypes(auth.value(param, "grant_type")) : null;
        String scope = auth.hasText(auth.value(param, "scope")) ? auth.normalizeScope(auth.value(param, "scope")) : null;
        String redirectUri = param.has("redirect_uri") ? auth.value(param, "redirect_uri") : null;
        Integer accessValidity = param.has("access_token_validity") ? Integer.valueOf(auth.positiveSeconds(param.opt("access_token_validity"), 0, "access_token_validity")) : null;
        Integer refreshValidity = param.has("refresh_token_validity") ? Integer.valueOf(auth.positiveSeconds(param.opt("refresh_token_validity"), 0, "refresh_token_validity")) : null;

        boolean applyClientName = auth.hasText(clientName);
        boolean applyDescription = param.has("description");
        boolean applyGrantType = auth.hasText(grantType);
        boolean applyScope = auth.hasText(scope);
        boolean applyRedirectUri = param.has("redirect_uri");
        boolean applyAccessValidity = accessValidity != null;
        boolean applyRefreshValidity = refreshValidity != null;

        if (!applyClientName && !applyDescription && !applyGrantType && !applyScope && !applyRedirectUri && !applyAccessValidity && !applyRefreshValidity) {
            JSONObject json = clientJson(client);
            json.put("secrets", secretSummary(auth.intValue(client, "client_db_id")));
            McpAUL.attachAuthorization(json, request);
            return json;
        }

        JSONObject update = versionedData(client, "client_db_id");
        if (applyClientName) {
            auth.putData(update, "client_name", clientName);
        }
        if (applyDescription) {
            update.put("description", description == null ? "" : description);
        }
        if (applyGrantType) {
            auth.putData(update, "grant_type", grantType);
        }
        if (applyScope) {
            auth.putData(update, "scope", scope);
        }
        if (applyRedirectUri) {
            update.put("redirect_uri", redirectUri == null ? "" : redirectUri);
        }
        if (applyAccessValidity) {
            auth.putData(update, "access_token_validity", accessValidity);
        }
        if (applyRefreshValidity) {
            auth.putData(update, "refresh_token_validity", refreshValidity);
        }
        AUL.setSysInfoToData(update, new Date(), true, actor(request, param));
        getClientMerge().update(update);

        Map<String, Object> updatedClient = loadActiveClient(managedClientId(request, param));
        JSONObject json = clientJson(updatedClient);
        json.put("secrets", secretSummary(auth.intValue(updatedClient, "client_db_id")));
        McpAUL.attachAuthorization(json, request);
        logger.info("Updated OAuth client clientId=" + auth.stringValue(updatedClient, "client_id")
                + " clientDBId=" + auth.intValue(updatedClient, "client_db_id"));
        return json;
    }
}
