package mcp.service;

import java.lang.reflect.Method;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.springframework.security.crypto.password.PasswordEncoder;

import mcp.server.ac.MAC;
import mcp.support.Auth;
import webview.server.ac.AC;
import webview.server.ac.PA;

/**
 * Allows a configured root administrator to rotate a client secret
 * even when the client can no longer authenticate itself.
 */
public class OAuthAdminRotateSecret extends OAuthAbstactService {

    private Logger logger = Logger.getLogger(getClass());
    private PasswordEncoder passwordEncoder = null;

    public @Override JSONObject doLogic(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request " + requestSummary("oauth-admin-rotate-secret", arg.optJSONObject(PA.PARAM)));
        HttpServletResponse response = (HttpServletResponse) objs[1];
        return adminRotateSecret(arg.getJSONObject(PA.PARAM), response);
    }

    private JSONObject adminRotateSecret(JSONObject param, HttpServletResponse response) throws Exception {
        Auth auth = auth();
        String loginId = auth.required(param, "login_id");
        String password = auth.required(param, "password");
        authenticateAdmin(loginId, password);
        Map<String, Object> client = resolveTargetClient(param, auth);
        JSONObject json = rotateClientSecretInternal(client, loginId);
        json.put("rotated_by_login_id", loginId);
        logger.warn("Admin rotated client secret loginId=" + loginId
                + " clientId=" + auth.stringValue(client, "client_id")
                + " clientDBId=" + auth.intValue(client, "client_db_id"));
        applySensitiveResponseHeaders(response);
        return json;
    }

    private Map<String, Object> resolveTargetClient(JSONObject param, Auth auth) throws Exception {
        String clientId = auth.value(param, "client_id");
        if (auth.hasText(clientId)) {
            return loadActiveClient(clientId);
        }
        String clientDBId = auth.coalesce(auth.value(param, "client_db_id"), auth.value(param, "registered_client_db_id"));
        if (!auth.hasText(clientDBId) || !clientDBId.trim().matches("\\d+")) {
            throw new Exception(MAC.msg("ERR-006"));
        }
        return loadActiveClientByDBId(Integer.parseInt(clientDBId.trim()));
    }

    private void authenticateAdmin(String loginId, String password) throws Exception {
        List<?> roots = (List<?>) AC.sys.getBean("root");
        for (Object root : roots) {
            String rootLoginId = readString(root, "getLoginId");
            String storedPassword = readString(root, "getPasswd");
            if (rootLoginId == null || storedPassword == null) {
                continue;
            }
            if (!loginId.equals(rootLoginId)) {
                continue;
            }
            if (password.equals(storedPassword) || matchesEncodedPassword(password, storedPassword)) {
                logger.info("Admin authentication succeeded loginId=" + loginId);
                return;
            }
        }
        logger.warn("Admin authentication failed loginId=" + loginId);
        throw new Exception(MAC.msg("ERR-100"));
    }

    private boolean matchesEncodedPassword(String rawPassword, String encodedPassword) {
        if (passwordEncoder == null || rawPassword == null || encodedPassword == null) {
            return false;
        }
        try {
            return passwordEncoder.matches(rawPassword, encodedPassword);
        } catch (Exception e) {
            return false;
        }
    }

    private String readString(Object bean, String getterName) {
        if (bean == null) {
            return null;
        }
        try {
            Method getter = bean.getClass().getMethod(getterName);
            Object value = getter.invoke(bean);
            return value == null ? null : String.valueOf(value);
        } catch (Exception e) {
            return null;
        }
    }

    public PasswordEncoder getPasswordEncoder() {
        return passwordEncoder;
    }

    public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }
}
