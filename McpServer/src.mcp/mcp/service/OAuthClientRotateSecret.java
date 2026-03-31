package mcp.service;

import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONObject;

import mcp.support.Auth;
import webview.server.ac.PA;

public class OAuthClientRotateSecret extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());
    
    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-client-rotate-secret", arg.optJSONObject(PA.PARAM)));
        HttpServletRequest request = (HttpServletRequest) objs[0];
        HttpServletResponse response = (HttpServletResponse) objs[1];
        return rotateClientSecret(arg.getJSONObject(PA.PARAM), request, response);
    }

    private JSONObject rotateClientSecret(JSONObject param, HttpServletRequest request, HttpServletResponse response) throws Exception {
        Auth auth = auth();
        auth.requireAuthorization(request, param);
        Map<String, Object> client = loadActiveClient(managedClientId(request, param));
        JSONObject result = rotateClientSecretInternal(client, actor(request, param));
        logger.info("Rotated client secret clientId=" + auth.stringValue(client, "client_id")
                + " clientDBId=" + auth.intValue(client, "client_db_id"));
        applySensitiveResponseHeaders(response);
        return result;
    }
}

