package mcp.service.oauth;

import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.json.JSONObject;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import webview.server.ac.PA;
import webview.server.db.DBQuery;

public class ClientRepository implements RegisteredClientRepository {

    private DBQuery clientQuery = null;
    private DBQuery clientSecretQuery = null;

    public void save(RegisteredClient registeredClient) {
        throw new UnsupportedOperationException("Use OAuth service classes to persist registered clients.");
    }

    public RegisteredClient findById(String id) {
        try {
            if (!hasText(id) || !id.trim().matches("\\d+")) {
                return null;
            }
            Map<String, Object> client = findClientRowByClientDBId(Integer.parseInt(id.trim()));
            return client == null ? null : toRegisteredClient(client, loadSecrets(intValue(client, "client_db_id")));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load registered client by id.", e);
        }
    }

    public RegisteredClient findByClientId(String clientId) {
        try {
            if (!hasText(clientId)) {
                return null;
            }
            Map<String, Object> client = findClientRowByClientId(clientId);
            return client == null ? null : toRegisteredClient(client, loadSecrets(intValue(client, "client_db_id")));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load registered client by client_id.", e);
        }
    }
    
    public Map<String, Object> findClientRowByClientDBId(int clientDBId) {
        try {
            return firstOrNull(queryRows(clientQuery, "client_db_id", Integer.valueOf(clientDBId)));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load client row by client_db_id.", e);
        }
    }

    public Map<String, Object> findClientRowByClientId(String clientId) {
        try {
            return firstOrNull(queryRows(clientQuery, "client_id", clientId));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load client row by client_id.", e);
        }
    }

    public List<Map<String, Object>> loadSecrets(int clientDBId) {
        try {
            return queryRows(clientSecretQuery, "client_db_id", Integer.valueOf(clientDBId));
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load client secrets.", e);
        }
    }

    public RegisteredClient toRegisteredClient(Map<String, Object> client, List<Map<String, Object>> secrets) throws Exception {
        RegisteredClient.Builder builder = RegisteredClient.withId(String.valueOf(client.get("client_db_id")))
                .clientId(stringValue(client, "client_id"))
                .clientIdIssuedAt(toInstant(client.get("created")))
                .clientName(stringValue(client, "client_name"))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
                .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).requireProofKey(false).build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofSeconds(intValue(client, "access_token_validity")))
                        .refreshTokenTimeToLive(Duration.ofSeconds(intValue(client, "refresh_token_validity")))
                        .reuseRefreshTokens(false)
                        .build());

        Map<String, Object> latestSecret = latestUsableSecret(secrets);
        if (latestSecret != null) {
            builder.clientSecret(stringValue(latestSecret, "client_secret_hash"));
            Timestamp secretExpiresAt = timestamp(latestSecret.get("expires_at"));
            if (secretExpiresAt != null) {
                builder.clientSecretExpiresAt(secretExpiresAt.toInstant());
            }
        }

        for (String grantType : split(stringValue(client, "grant_type"))) {
            builder.authorizationGrantType(toGrantType(grantType));
        }
        if (!hasText(stringValue(client, "grant_type"))) {
            builder.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS);
        }

        for (String scope : split(stringValue(client, "scope"))) {
            builder.scope(scope);
        }

        String redirectUri = stringValue(client, "redirect_uri");
        if (hasText(redirectUri)) {
            for (String current : split(redirectUri)) {
                builder.redirectUri(current);
            }
        }

        return builder.build();
    }

    private Map<String, Object> latestUsableSecret(List<Map<String, Object>> secrets) {
        Instant now = Instant.now();
        for (Map<String, Object> secret : secrets) {
            int status = intValue(secret, "status");
            if (status == mcp.server.McpKY.SECRET_STATUS_REVOKED) {
                continue;
            }
            Timestamp expiresAt = timestamp(secret.get("expires_at"));
            if (expiresAt != null && !now.isBefore(expiresAt.toInstant())) {
                continue;
            }
            return secret;
        }
        return secrets == null || secrets.isEmpty() ? null : secrets.get(0);
    }

    private AuthorizationGrantType toGrantType(String grantType) {
        if ("client_credentials".equals(grantType)) {
            return AuthorizationGrantType.CLIENT_CREDENTIALS;
        }
        if ("refresh_token".equals(grantType)) {
            return AuthorizationGrantType.REFRESH_TOKEN;
        }
        return new AuthorizationGrantType(grantType);
    }

    private List<Map<String, Object>> queryRows(DBQuery query, Object... values) throws Exception {
        JSONObject param = new JSONObject();
        JSONObject where = new JSONObject();
        for (int i = 0; i < values.length; i += 2) {
            Object value = values[i + 1];
            if (value != null) {
                where.put(String.valueOf(values[i]), value);
            }
        }
        if (where.length() > 0) {
            param.put(PA.WHERE, where);
        }
        return query.loadFromDB(param);
    }

    private Map<String, Object> firstOrNull(List<Map<String, Object>> rows) {
        return rows == null || rows.isEmpty() ? null : rows.get(0);
    }

    private Set<String> split(String raw) {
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

    private boolean hasText(String value) {
        return value != null && value.trim().length() > 0;
    }

    private int intValue(Map<String, Object> row, String key) {
        return ((Number) row.get(key)).intValue();
    }

    private String stringValue(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? null : String.valueOf(value);
    }

    private Timestamp timestamp(Object value) {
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

    private Instant toInstant(Object value) {
        Timestamp timestamp = timestamp(value);
        return timestamp == null ? null : timestamp.toInstant();
    }

    public DBQuery getClientQuery() {
        return clientQuery;
    }

    public void setClientQuery(DBQuery clientQuery) {
        this.clientQuery = clientQuery;
    }

    public DBQuery getClientSecretQuery() {
        return clientSecretQuery;
    }

    public void setClientSecretQuery(DBQuery clientSecretQuery) {
        this.clientSecretQuery = clientSecretQuery;
    }
}


