package mcp.support;

import java.util.Iterator;
import java.util.Locale;

import org.json.JSONArray;
import org.json.JSONObject;

import jakarta.servlet.http.HttpServletRequest;
import mcp.server.McpKY;

public class McpAUL {
    public static boolean hasAuthorization(HttpServletRequest request) {
        return getAuthorizationClientId(request) != null;
    }

    public static String getAuthorizationAuthType(HttpServletRequest request) {
        return stringAttribute(request, McpKY.REQUEST_ATTR_AUTH_TYPE);
    }

    public static Integer getAuthorizationClientDBId(HttpServletRequest request) {
        return integerAttribute(request, McpKY.REQUEST_ATTR_AUTH_CLIENT_DB_ID);
    }

    public static String getAuthorizationClientId(HttpServletRequest request) {
        return stringAttribute(request, McpKY.REQUEST_ATTR_AUTH_CLIENT_ID);
    }

    public static String getAuthorizationScope(HttpServletRequest request) {
        return stringAttribute(request, McpKY.REQUEST_ATTR_AUTH_SCOPE);
    }

    public static Integer getAuthorizationTokenDBId(HttpServletRequest request) {
        return integerAttribute(request, McpKY.REQUEST_ATTR_AUTH_TOKEN_DB_ID);
    }

    public static void rememberAuthorization(HttpServletRequest request, String authType, int clientDBId, String clientId, String scope, Integer tokenDBId) {
        if (request == null) {
            return;
        }
        request.setAttribute(McpKY.REQUEST_ATTR_AUTH_TYPE, authType);
        request.setAttribute(McpKY.REQUEST_ATTR_AUTH_CLIENT_DB_ID, Integer.valueOf(clientDBId));
        request.setAttribute(McpKY.REQUEST_ATTR_AUTH_CLIENT_ID, clientId);
        request.setAttribute(McpKY.REQUEST_ATTR_AUTH_SCOPE, scope);
        if (tokenDBId != null) {
            request.setAttribute(McpKY.REQUEST_ATTR_AUTH_TOKEN_DB_ID, tokenDBId);
        } else {
            request.removeAttribute(McpKY.REQUEST_ATTR_AUTH_TOKEN_DB_ID);
        }
    }

    public static void attachAuthorization(JSONObject json, HttpServletRequest request) throws Exception {
        if (json == null || request == null) {
            return;
        }
        String clientId = getAuthorizationClientId(request);
        if (clientId != null) {
            json.put(McpKY.PARAM_AUTH_CLIENT_ID, clientId);
        }
        String scope = getAuthorizationScope(request);
        if (scope != null) {
            json.put(McpKY.PARAM_AUTH_SCOPE, scope);
        }
        String authType = getAuthorizationAuthType(request);
        if (authType != null) {
            json.put(McpKY.PARAM_AUTH_TYPE, authType);
        }
        Integer tokenDBId = getAuthorizationTokenDBId(request);
        if (tokenDBId != null) {
            json.put(McpKY.PARAM_AUTH_TOKEN_DB_ID, tokenDBId);
        }
    }

    private static String stringAttribute(HttpServletRequest request, String key) {
        Object value = request == null ? null : request.getAttribute(key);
        return value == null ? null : String.valueOf(value);
    }

    private static Integer integerAttribute(HttpServletRequest request, String key) {
        Object value = request == null ? null : request.getAttribute(key);
        if (value == null) {
            return null;
        }
        if (value instanceof Number) {
            return Integer.valueOf(((Number) value).intValue());
        }
        return Integer.valueOf(String.valueOf(value));
    }

    private static boolean maskKey(String key) {
        String normalized = key == null ? "" : key.toLowerCase(Locale.ROOT);
        for (String sensitive : McpKY.SENSITIVE_KEYS) {
            if (normalized.equals(sensitive) || normalized.contains(sensitive)) {
                return true;
            }
        }
        return false;
    }

    private static String maskValue(String value) {
        if (value == null || value.length() <= 8) {
            return "***";
        }
        return value.substring(0, 4) + "..." + value.substring(value.length() - 4);
    }

    public static JSONObject maskSensitive(JSONObject source) throws Exception {
        JSONObject masked = new JSONObject();
        Iterator<?> iterator = source.keys();
        while (iterator.hasNext()) {
            String key = String.valueOf(iterator.next());
            Object value = source.get(key);
            if (value instanceof JSONObject) {
                masked.put(key, maskSensitive((JSONObject) value));
            } else if (value instanceof JSONArray) {
                masked.put(key, maskSensitive((JSONArray) value));
            } else if (maskKey(key)) {
                masked.put(key, maskValue(String.valueOf(value)));
            } else {
                masked.put(key, value);
            }
        }
        return masked;
    }

    public static JSONArray maskSensitive(JSONArray source) throws Exception {
        JSONArray masked = new JSONArray();
        for (int i = 0; i < source.length(); i++) {
            Object value = source.get(i);
            if (value instanceof JSONObject) {
                masked.put(maskSensitive((JSONObject) value));
            } else if (value instanceof JSONArray) {
                masked.put(maskSensitive((JSONArray) value));
            } else {
                masked.put(value);
            }
        }
        return masked;
    }

    public static String maskSensitiveText(String text) throws Exception {
        if (text == null) {
            return null;
        }
        String trimmed = text.trim();
        if (trimmed.startsWith("{")) {
            return maskSensitive(new JSONObject(trimmed)).toString();
        }
        if (trimmed.startsWith("[")) {
            return maskSensitive(new JSONArray(trimmed)).toString();
        }
        String masked = text;
        for (String key : McpKY.SENSITIVE_KEYS) {
            masked = masked.replaceAll("(?i)(" + java.util.regex.Pattern.quote(key) + "\"\\s*:\\s*\")([^\"]+)(\")", "$1***$3");
            masked = masked.replaceAll("(?i)(" + java.util.regex.Pattern.quote(key) + "\\s*[=:]\\s*)([^&,\\]\\}\\s]+)", "$1***");
        }
        masked = masked.replaceAll("(?i)(Authorization\\s*[:=]\\s*Bearer\\s+)([^\\s,]+)", "$1***");
        return masked;
    }
}

