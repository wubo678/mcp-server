package mcp.support;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.util.Base64;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.apache.log4j.Logger;
import org.json.JSONObject;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import mcp.server.McpKY;
import mcp.server.ac.MAC;
import mcp.service.oauth.OAuthAuthorizationService;
import mcp.service.oauth.JwtAccessTokenService;
import mcp.service.oauth.ClientRepository;
import mcp.server.vo.McpClient;
import com.nimbusds.jwt.JWTClaimsSet;

public class Auth {

    private Logger logger = Logger.getLogger(getClass());
    
    private final SecureRandom secureRandom = new SecureRandom();

    private ClientRepository clientRepository = null;
    private OAuthAuthorizationService authorizationService = null;
    private JwtAccessTokenService jwtAccessTokenService = null;
    private PasswordEncoder passwordEncoder = null;
    public String HEADER_AUTH = "Authorization";
    public String LEGACY_HEADER_AUTH = "X-AUTH";

    public void checkLogedInRefreshToken(HttpServletRequest request, HttpServletResponse response, JSONObject param) throws Exception {
        authorize(request, param);
        applySensitiveResponseHeaders(response);
    }

    public void authorize(HttpServletRequest request, JSONObject param) throws Exception {
        if (McpAUL.hasAuthorization(request)) {
            return;
        }

        String bearerToken = extractBearerToken(request);
        if (hasText(bearerToken)) {
            authenticateAccessToken(bearerToken, request);
        } else {
            McpClient credentials = resolveClientCredentials(request, param, false);
            if (credentials == null) {
                throw new Exception(MAC.msg("ERR-034"));
            }
            authenticateClientCredentials(credentials.getClientId(), credentials.getClientSecret(), request);
        }
    }

    public void requireAuthorization(HttpServletRequest request, JSONObject param) throws Exception {
        if (!McpAUL.hasAuthorization(request)) {
            authorize(request, param);
        }
    }

    public void requireAccessToken(HttpServletRequest request, JSONObject param) throws Exception {
        if (McpAUL.hasAuthorization(request) && "access_token".equals(McpAUL.getAuthorizationAuthType(request))) {
            return;
        }
        String bearerToken = extractBearerToken(request);
        if (!hasText(bearerToken)) {
            throw new Exception(MAC.msg("ERR-036"));
        }
        authenticateAccessToken(bearerToken, request);
    }

    public void authenticateClientCredentials(String clientId, String clientSecret, HttpServletRequest request) throws Exception {
        if (!hasText(clientId) || !hasText(clientSecret)) {
            logger.warn("Client credential authentication rejected: missing client_id or client_secret.");
            throw new Exception(MAC.msg("ERR-035"));
        }

        Map<String, Object> client = clientRepository.findClientRowByClientId(clientId);
        if (client == null) {
            logger.warn("Client credential authentication rejected: unknown clientId=" + clientId);
            throw new Exception(MAC.msg("ERR-035"));
        }
        if (intValue(client, "status") != McpKY.CLIENT_STATUS_ACTIVE) {
            logger.warn("Client credential authentication rejected: inactive clientId=" + clientId
                    + " clientDBId=" + intValue(client, "client_db_id"));
            throw new Exception(MAC.msg("ERR-040"));
        }

        Instant now = Instant.now();
        for (Map<String, Object> secret : clientRepository.loadSecrets(intValue(client, "client_db_id"))) {
            if (intValue(secret, "status") == McpKY.SECRET_STATUS_REVOKED) {
                continue;
            }
            Timestamp expiresAt = timestamp(secret.get("expires_at"));
            if (expiresAt != null && !now.isBefore(expiresAt.toInstant())) {
                continue;
            }
            if (encoder().matches(clientSecret, stringValue(secret, "client_secret_hash"))) {
                McpAUL.rememberAuthorization(request, "client_secret", intValue(client, "client_db_id"), stringValue(client, "client_id"), stringValue(client, "scope"), null);
                logger.info("Client credentials authenticated clientId=" + stringValue(client, "client_id")
                        + " clientDBId=" + intValue(client, "client_db_id"));
                return;
            }
        }

        logger.warn("Client credential authentication rejected: invalid secret for clientId=" + clientId);
        throw new Exception(MAC.msg("ERR-039"));
    }

    public void authenticateAccessToken(String accessToken) throws Exception {
        authenticateAccessToken(accessToken, null);
    }

    public void authenticateAccessToken(String accessToken, HttpServletRequest request) throws Exception {
        if (!hasText(accessToken)) {
            logger.warn("Access token authentication rejected: missing access token.");
            throw new Exception(MAC.msg("ERR-036"));
        }

        JWTClaimsSet claims = null;
        try {
            claims = jwtAccessTokenService.validate(accessToken);
        } catch (Exception e) {
            logger.warn("Access token authentication rejected: JWT validation failed: " + e.getMessage());
            throw new Exception(MAC.msg("ERR-036"), e);
        }
        OAuth2Authorization authorization = authorizationService.findByToken(accessToken, org.springframework.security.oauth2.server.authorization.OAuth2TokenType.ACCESS_TOKEN);
        if (authorization == null || authorization.getAccessToken() == null || !authorization.getAccessToken().isActive()) {
            logger.warn("Access token authentication rejected: token not found or inactive.");
            throw new Exception(MAC.msg("ERR-036"));
        }

        Object claimClientDBId = claims.getClaim("client_db_id");
        Integer clientDBId = null;
        try {
            clientDBId = claimClientDBId instanceof Number ? Integer.valueOf(((Number) claimClientDBId).intValue()) : Integer.valueOf(String.valueOf(claimClientDBId));
        } catch (Exception e) {
            logger.warn("Access token authentication rejected: invalid client_db_id claim.");
            throw new Exception(MAC.msg("ERR-036"), e);
        }
        Integer authorizationClientId = (Integer) authorization.getAttribute(OAuthAuthorizationService.ATTR_CLIENT_DB_ID);
        if (authorizationClientId == null || authorizationClientId.intValue() != clientDBId.intValue()) {
            logger.warn("Access token authentication rejected: authorization client mismatch clientDBId=" + clientDBId);
            throw new Exception(MAC.msg("ERR-036"));
        }
        Map<String, Object> client = clientDBId == null ? null : clientRepository.findClientRowByClientDBId(clientDBId.intValue());
        if (client == null || intValue(client, "status") != McpKY.CLIENT_STATUS_ACTIVE) {
            logger.warn("Access token authentication rejected: client inactive or missing clientDBId=" + clientDBId);
            throw new Exception(MAC.msg("ERR-036"));
        }

        String scope = claims.getStringClaim("scope");
        if (!hasText(scope)) {
            scope = join(authorization.getAuthorizedScopes());
        }
        if (!hasText(scope)) {
            scope = stringValue(client, "scope");
        }
        Integer tokenDBId = (Integer) authorization.getAttribute(OAuthAuthorizationService.ATTR_TOKEN_DB_ID);
        String clientId = claims.getStringClaim("client_id");
        if (!hasText(clientId)) {
            clientId = stringValue(client, "client_id");
        }
        McpAUL.rememberAuthorization(request, "access_token", intValue(client, "client_db_id"), clientId, scope, tokenDBId);
        logger.info("Access token authenticated clientId=" + clientId
                + " clientDBId=" + intValue(client, "client_db_id")
                + " tokenDBId=" + tokenDBId
                + " scope=" + scope);
    }

    public McpClient resolveClientCredentials(HttpServletRequest request, JSONObject param, boolean required) throws Exception {
        String clientId = value(param, "client_id");
        String clientSecret = value(param, "client_secret");
        if (hasText(clientId) && hasText(clientSecret)) {
            return buildClientCredentials(clientId, clientSecret);
        }

        String authorization = header(request, HEADER_AUTH);
        if (!hasText(authorization)) {
            authorization = header(request, LEGACY_HEADER_AUTH);
        }
        if (hasText(authorization) && authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
            String decoded = new String(Base64.getDecoder().decode(authorization.substring(6).trim()), StandardCharsets.UTF_8);
            int index = decoded.indexOf(':');
            if (index > 0) {
                return buildClientCredentials(decoded.substring(0, index), decoded.substring(index + 1));
            }
        }

        if (required) {
            throw new Exception(MAC.msg("ERR-035"));
        }
        return null;
    }

    private McpClient buildClientCredentials(String clientId, String clientSecret) {
        McpClient client = new McpClient();
        client.setClientId(clientId);
        client.setClientSecret(clientSecret);

        RegisteredClient registeredClient = clientRepository.findByClientId(clientId);
        Map<String, Object> clientRow = clientRepository.findClientRowByClientId(clientId);
        if (registeredClient != null && clientRow != null) {
            client.setClientDBId(Integer.valueOf(Integer.parseInt(registeredClient.getId())));
            client.setClientName(registeredClient.getClientName());
            client.setGrantType(stringValue(clientRow, "grant_type"));
            client.setScope(join(registeredClient.getScopes()));
            client.setStatus(Integer.valueOf(intValue(clientRow, "status")));
            client.setRedirectUri(stringValue(clientRow, "redirect_uri"));
            client.setPasswordEncoder(passwordEncoder);
        }

        return client;
    }

    public String encodeSecret(String value) throws Exception {
        return encoder().encode(value);
    }

    public String normalizeGrantTypes(String rawGrantTypes) throws Exception {
        Set<String> values = split(rawGrantTypes);
        for (String value : values) {
            if (!McpKY.GRANT_TYPES.contains(value)) {
                throw new Exception(MAC.msg("ERR-037"));
            }
        }
        return values.isEmpty() ? McpKY.DEFAULT_GRANT_TYPES : join(values);
    }

    public String normalizeGrantType(String rawGrantType) throws Exception {
        if (!hasText(rawGrantType) || !McpKY.GRANT_TYPES.contains(rawGrantType.trim())) {
            throw new Exception(MAC.msg("ERR-037"));
        }
        return rawGrantType.trim();
    }

    public String normalizeScope(String rawScope) {
        Set<String> values = split(rawScope);
        return values.isEmpty() ? McpKY.DEFAULT_SCOPE : join(values);
    }

    public Set<String> split(String raw) {
        Set<String> values = new LinkedHashSet<String>();
        if (!hasText(raw)) {
            return values;
        }
        for (String token : raw.split("[,\\s]+")) {
            if (hasText(token)) {
                values.add(token.trim());
            }
        }
        return values;
    }

    public String join(Set<String> values) {
        StringBuilder builder = new StringBuilder();
        for (String value : values) {
            if (builder.length() > 0) {
                builder.append(',');
            }
            builder.append(value);
        }
        return builder.toString();
    }

    public String actor(String createdByDefault, String clientId, JSONObject param) throws Exception {
        String actor = coalesce(value(param, "updated_by"), value(param, "created_by"));
        if (!hasText(actor) && hasText(clientId)) {
            actor = clientId;
        }
        return hasText(actor) ? actor : createdByDefault;
    }

    public int positiveSeconds(Object value, int defaultValue, String fieldName) throws Exception {
        if (value == null || JSONObject.NULL.equals(value) || String.valueOf(value).trim().length() == 0) {
            return defaultValue;
        }
        try {
            int seconds = Integer.parseInt(String.valueOf(value).trim());
            if (seconds <= 0) {
                throw new NumberFormatException(fieldName);
            }
            return seconds;
        } catch (NumberFormatException e) {
            throw new Exception(fieldName + " must be a positive integer.", e);
        }
    }

    public void putData(JSONObject data, String key, Object value) throws Exception {
        if (value != null) {
            data.put(key, value);
        }
    }

    public String required(JSONObject param, String key) throws Exception {
        String value = value(param, key);
        if (!hasText(value)) {
            throw new Exception(MAC.msg("ERR-006"));
        }
        return value;
    }

    public String value(JSONObject param, String key) {
        if (param == null || !param.has(key) || param.isNull(key)) {
            return null;
        }
        String value = String.valueOf(param.get(key)).trim();
        return value.length() == 0 ? null : value;
    }

    public String randomValue(String prefix, int bytes) {
        byte[] random = new byte[bytes];
        secureRandom.nextBytes(random);
        return prefix + Base64.getUrlEncoder().withoutPadding().encodeToString(random);
    }

    public String hashToken(String token) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));
        StringBuilder builder = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            builder.append(String.format(Locale.ROOT, "%02x", Integer.valueOf(b & 0xff)));
        }
        return builder.toString();
    }

    public String dbTimestamp(Instant instant) {
        return new SimpleDateFormat("yyyy/MM/dd HH:mm:ss.SSS").format(java.util.Date.from(instant));
    }

    public int intValue(Map<String, Object> row, String key) {
        return ((Number) row.get(key)).intValue();
    }

    public String stringValue(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? null : String.valueOf(value);
    }

    public Timestamp timestamp(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Timestamp) {
            return (Timestamp) value;
        }
        if (value instanceof java.util.Date) {
            return new Timestamp(((java.util.Date) value).getTime());
        }
        return Timestamp.valueOf(String.valueOf(value));
    }

    public String iso(Timestamp timestamp) {
        return timestamp == null ? null : timestamp.toInstant().toString();
    }

    public int toSeconds(long millis) {
        return Math.toIntExact(millis / 1000L);
    }

    public boolean hasText(String value) {
        return value != null && value.trim().length() > 0;
    }

    public String coalesce(String first, String second) {
        return hasText(first) ? first : second;
    }

    private void applySensitiveResponseHeaders(HttpServletResponse response) {
        if (response != null) {
            response.setHeader("Cache-Control", "no-store");
            response.setHeader("Pragma", "no-cache");
        }
    }

    private PasswordEncoder encoder() throws Exception {
        if (passwordEncoder == null) {
            throw new Exception("PasswordEncoder is required.");
        }
        return passwordEncoder;
    }

    private String extractBearerToken(HttpServletRequest request) {
        String authorization = header(request, HEADER_AUTH);
        if (hasText(authorization) && authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return authorization.substring(7).trim();
        }
        String legacy = header(request, LEGACY_HEADER_AUTH);
        return hasText(legacy) ? legacy.trim() : null;
    }

    private String header(HttpServletRequest request, String name) {
        if (request == null) {
            return null;
        }
        Enumeration<?> headerNames = request.getHeaderNames();
        while (headerNames != null && headerNames.hasMoreElements()) {
            String current = String.valueOf(headerNames.nextElement());
            if (name.equalsIgnoreCase(current)) {
                return request.getHeader(current);
            }
        }
        return null;
    }

    public void setClientRepository(ClientRepository clientRepository) {
        this.clientRepository = clientRepository;
    }

    public void setAuthorizationService(OAuthAuthorizationService authorizationService) {
        this.authorizationService = authorizationService;
    }

    public void setJwtAccessTokenService(JwtAccessTokenService jwtAccessTokenService) {
        this.jwtAccessTokenService = jwtAccessTokenService;
    }

    public JwtAccessTokenService getJwtAccessTokenService() {
        return jwtAccessTokenService;
    }

    public void setPasswordEncoder(PasswordEncoder passwordEncoder) {
        this.passwordEncoder = passwordEncoder;
    }
}

