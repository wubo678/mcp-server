package mcp.auth;

import java.util.Collections;
import java.util.List;
import java.util.Map;

import org.apache.log4j.Logger;

import io.modelcontextprotocol.server.transport.ServerTransportSecurityException;
import io.modelcontextprotocol.server.transport.ServerTransportSecurityValidator;
import mcp.server.McpKY;
import mcp.support.Auth;
import webview.server.ac.AC;

public class OAuthServerTransportSecurityValidator implements ServerTransportSecurityValidator {

    private Logger logger = Logger.getLogger(getClass());

    private List<String> allowedOrigins = Collections.emptyList();
    private List<String> allowedHosts = Collections.emptyList();

    public @Override void validateHeaders(Map<String, List<String>> headers) throws ServerTransportSecurityException {
        if (headers == null) {
            headers = Collections.emptyMap();
        }

        validateOrigin(headers);
        validateHost(headers);

        String authorization = firstHeader(headers, "Authorization");
        if (authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            validateAccessToken(authorization.substring(7).trim());
            return;
        }

        String legacy = firstHeader(headers, "X-AUTH");
        if (legacy != null && legacy.trim().length() > 0) {
            validateAccessToken(legacy.trim());
            return;
        }

        logger.warn("Rejected MCP request due to missing Bearer token.");
        throw new ServerTransportSecurityException(401, "Missing Bearer token");
    }

    private void validateAccessToken(String token) throws ServerTransportSecurityException {
        try {
            Auth auth = (Auth) AC.sys.getBean(McpKY.AUTH);
            auth.authenticateAccessToken(token);
        } catch (Exception e) {
            logger.warn("Rejected MCP request due to invalid access token: " + e.getMessage());
            throw new ServerTransportSecurityException(401, "Invalid access token");
        }
    }

    private void validateOrigin(Map<String, List<String>> headers) throws ServerTransportSecurityException {
        if (allowedOrigins == null || allowedOrigins.isEmpty()) {
            return;
        }
        String origin = firstHeader(headers, "Origin");
        if (origin == null || origin.trim().length() == 0) {
            return;
        }
        for (String allowed : allowedOrigins) {
            if (matchWithOptionalWildcard(origin, allowed)) {
                return;
            }
        }
        logger.warn("Rejected MCP request due to invalid Origin header: " + origin);
        throw new ServerTransportSecurityException(403, "Invalid Origin header");
    }

    private void validateHost(Map<String, List<String>> headers) throws ServerTransportSecurityException {
        if (allowedHosts == null || allowedHosts.isEmpty()) {
            return;
        }
        String host = firstHeader(headers, "Host");
        if (host == null || host.trim().length() == 0) {
            logger.warn("Rejected MCP request due to missing Host header.");
            throw new ServerTransportSecurityException(421, "Invalid Host header");
        }
        for (String allowed : allowedHosts) {
            if (matchWithOptionalWildcard(host, allowed)) {
                return;
            }
        }
        logger.warn("Rejected MCP request due to invalid Host header: " + host);
        throw new ServerTransportSecurityException(421, "Invalid Host header");
    }

    private boolean matchWithOptionalWildcard(String actual, String allowed) {
        if (allowed == null) {
            return false;
        }
        if (allowed.equals(actual)) {
            return true;
        }
        if (allowed.endsWith(":*")) {
            String prefix = allowed.substring(0, allowed.length() - 2);
            return actual.equals(prefix) || actual.startsWith(prefix + ":");
        }
        return false;
    }

    private String firstHeader(Map<String, List<String>> headers, String key) {
        if (headers == null || headers.isEmpty() || key == null) {
            return null;
        }

        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (entry.getKey() != null && key.equalsIgnoreCase(entry.getKey())) {
                List<String> values = entry.getValue();
                if (values != null && !values.isEmpty()) {
                    String value = values.get(0);
                    return value == null ? null : value.trim();
                }
            }
        }
        return null;
    }

    public void setAllowedOrigins(List<String> allowedOrigins) {
        this.allowedOrigins = allowedOrigins == null ? Collections.<String>emptyList() : allowedOrigins;
    }

    public void setAllowedHosts(List<String> allowedHosts) {
        this.allowedHosts = allowedHosts == null ? Collections.<String>emptyList() : allowedHosts;
    }
}
