package mcp.service;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;

import org.apache.log4j.Logger;
import org.json.JSONObject;

import mcp.support.McpAUL;
import webview.server.ac.PA;

public class OAuthClientGet extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());

    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-client-get", arg.optJSONObject(PA.PARAM)));
        HttpServletRequest request = (HttpServletRequest) objs[0];
        return getClient(arg.getJSONObject(PA.PARAM), request);
    }

    private JSONObject getClient(JSONObject param, HttpServletRequest request) throws Exception {
        auth().requireAuthorization(request, param);
        Map<String, Object> client = loadActiveClient(managedClientId(request, param));
        JSONObject json = clientJson(client);
        json.put("secrets", secretSummary(auth().intValue(client, "client_db_id")));
        McpAUL.attachAuthorization(json, request);
        return json;
    }
}
