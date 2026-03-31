package mcp.server;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Central constants for MCP OAuth state values, parameter names, and shared ids.
 */
public interface McpKY {
    public static final int
        CLIENT_STATUS_ACTIVE   = 0,
        CLIENT_STATUS_REVOKED  = 1,
        SECRET_STATUS_ACTIVE   = 0,
        SECRET_STATUS_REVOKED  = 1,
        SECRET_STATUS_ROTATED  = 2,
        JWT_KEY_STATUS_ACTIVE  = 0,
        JWT_KEY_STATUS_REVOKED = 1,
        JWT_KEY_STATUS_ROTATED = 2,
        ACCESS_TOKEN_STATUS_ACTIVE    = 0,
        ACCESS_TOKEN_STATUS_REVOKED   = 1,
        REFRESH_TOKEN_STATUS_ACTIVE   = 0,
        REFRESH_TOKEN_STATUS_REVOKED  = 1,
        REFRESH_TOKEN_STATUS_REPLAYED = 2,
        REFRESH_TOKEN_STATUS_CONSUMED = 3;

    public static final Set<String> GRANT_TYPES = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList("client_credentials", "refresh_token")));
    public static final Set<String> SENSITIVE_KEYS = Collections.unmodifiableSet(new HashSet<String>(Arrays.asList(
            "client_secret",
            "access_token",
            "refresh_token",
            "authorization",
            "x-auth",
            "password",
            "passwd")));

    public static final String
        DEFAULT_SCOPE                   = "read",
        DEFAULT_GRANT_TYPES             = "client_credentials,refresh_token",
        REQUEST_ATTR_AUTH_TYPE          = "mcp.oauth.authType",
        REQUEST_ATTR_AUTH_CLIENT_DB_ID  = "mcp.oauth.clientDBId",
        REQUEST_ATTR_AUTH_CLIENT_ID     = "mcp.oauth.clientId",
        REQUEST_ATTR_AUTH_SCOPE         = "mcp.oauth.scope",
        REQUEST_ATTR_AUTH_TOKEN_DB_ID   = "mcp.oauth.tokenDBId",
        PARAM_AUTH_CLIENT_ID            = "oauth_client_id",
        PARAM_AUTH_CLIENT_SECRET        = "oauth_client_secret",
        PARAM_AUTH_SCOPE                = "oauth_scope",
        PARAM_AUTH_TYPE                 = "oauth_auth_type",
        PARAM_AUTH_TOKEN_DB_ID          = "oauth_token_db_id",
        AUTH                            = "auth",
        REGISTERED_CLIENT_REPOSITORY    = "oauth-registered-client-repository",
        AUTHORIZATION_SERVICE           = "oauth-authorization-service",
        AUTHORIZATION_CONSENT_SERVICE   = "oauth-authorization-consent-service";
}
