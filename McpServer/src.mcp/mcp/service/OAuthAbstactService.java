package mcp.service;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.json.JSONArray;
import org.json.JSONObject;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.DefaultTransactionDefinition;

import mcp.server.IService;
import mcp.server.McpKY;
import mcp.server.ac.MAC;
import mcp.service.oauth.OAuthAuthorizationService;
import mcp.service.oauth.JwtAccessTokenService;
import mcp.service.oauth.ClientRepository;
import mcp.support.McpAUL;
import mcp.support.Auth;
import webview.server.ac.AC;
import webview.server.ac.PA;
import webview.server.db.DBMerge;
import webview.server.db.DBQuery;
import webview.support.AUL;
import webview.support.Logic;

public abstract class OAuthAbstactService implements IService {

    private Logic beforeLogic = null;
    private Logic afterLogic = null;

    private DBQuery clientQuery = null;
    private DBQuery clientSecretQuery = null;
    private DBQuery tokenQuery = null;
    private DBMerge clientMerge = null;
    private DBMerge clientSecretMerge = null;
    private DBMerge tokenMerge = null;
    private ClientRepository clientRepository = null;
    private OAuthAuthorizationService authorizationService = null;
    private OAuth2AuthorizationConsentService authorizationConsentService = null;
    private JwtAccessTokenService jwtAccessTokenService = null;
    private long accessTokenValidityMillis = 1000L * 60L * 60L * 24L;
    private long refreshTokenValidityMillis = 1000L * 60L * 60L * 24L * 30L;
    private long clientSecretValidityMillis = 1000L * 60L * 60L * 24L * 90L;
    private long rotatedSecretOverlapMillis = 1000L * 60L * 60L * 24L;
    private String algorithm = "bcrypt";
    private String createdByDefault = "oauth-system";
    private String clientIdPrefix = "mcp_";
    private String clientSecretPrefix = "mcs_";
    private String accessTokenPrefix = "at_";
    private String refreshTokenPrefix = "rt_";
    private int randomTokenBytes = 32;

    public JSONObject doIt(JSONObject arg, Object... objs) throws Exception {
        if (this.beforeLogic != null) {
            this.beforeLogic.logic(this, arg);
        }
        JSONObject rjson = this.doLogic(arg, objs);
        if (this.afterLogic != null) {
            this.afterLogic.logic(this, arg);
        }
        return rjson;
    }

    public abstract JSONObject doLogic(JSONObject arg, Object... objs) throws Exception;

    public static interface Work<T> {
        T run() throws Exception;
    }

    public Map<String, Object> loadActiveClient(String clientId) throws Exception {
        Auth auth = auth();
        Map<String, Object> row = getClientRepository().findClientRowByClientId(clientId);
        if (row == null) {
            throw new Exception(MAC.msg("ERR-035"));
        }
        if (auth.intValue(row, "status") != McpKY.CLIENT_STATUS_ACTIVE) {
            throw new Exception(MAC.msg("ERR-040"));
        }
        return row;
    }

    public Map<String, Object> loadActiveClientByDBId(int clientDBId) throws Exception {
        Auth auth = auth();
        Map<String, Object> row = getClientRepository().findClientRowByClientDBId(clientDBId);
        if (row == null) {
            throw new Exception(MAC.msg("ERR-035"));
        }
        if (auth.intValue(row, "status") != McpKY.CLIENT_STATUS_ACTIVE) {
            throw new Exception(MAC.msg("ERR-040"));
        }
        return row;
    }

    public RegisteredClient loadRegisteredClient(String clientId) throws Exception {
        RegisteredClient registeredClient = getClientRepository().findByClientId(clientId);
        if (registeredClient == null) {
            throw new Exception(MAC.msg("ERR-035"));
        }
        return registeredClient;
    }

    public JSONObject clientJson(Map<String, Object> client) throws Exception {
        Auth auth = auth();
        JSONObject json = new JSONObject();
        json.put("registered_client_db_id", String.valueOf(client.get("client_db_id")));
        json.put("client_id", auth.stringValue(client, "client_id"));
        json.put("client_name", auth.stringValue(client, "client_name"));
        json.put("description", auth.stringValue(client, "description"));
        json.put("grant_type", auth.stringValue(client, "grant_type"));
        json.put("scope", auth.stringValue(client, "scope"));
        json.put("status", auth.intValue(client, "status"));
        json.put("access_token_validity", auth.intValue(client, "access_token_validity"));
        json.put("refresh_token_validity", auth.intValue(client, "refresh_token_validity"));
        json.put("redirect_uri", auth.stringValue(client, "redirect_uri"));
        json.put("last_used_time", auth.iso(auth.timestamp(client.get("last_used_time"))));
        json.put("created", auth.iso(auth.timestamp(client.get("created"))));
        json.put("updated", auth.iso(auth.timestamp(client.get("updated"))));
        return json;
    }

    public JSONArray secretSummary(int clientDBId) throws Exception {
        Auth auth = auth();
        List<Map<String, Object>> rows = getClientRepository().loadSecrets(clientDBId);
        JSONArray array = new JSONArray();
        for (Map<String, Object> row : rows) {
            JSONObject json = new JSONObject();
            json.put("secret_version", auth.intValue(row, "secret_version"));
            json.put("status", auth.intValue(row, "status"));
            json.put("expires_at", auth.iso(auth.timestamp(row.get("expires_at"))));
            json.put("updated", auth.iso(auth.timestamp(row.get("updated"))));
            array.put(json);
        }
        return array;
    }

    protected JSONObject rotateClientSecretInternal(Map<String, Object> client, String updatedBy) throws Exception {
        Auth auth = auth();
        int clientDBId = auth.intValue(client, "client_db_id");
        String newSecret = auth.randomValue(getClientSecretPrefix(), getRandomTokenBytes());
        String newSecretHash = auth.encodeSecret(newSecret);
        Instant now = Instant.now();
        Timestamp oldSecretExpiresAt = Timestamp.from(now.plusMillis(getRotatedSecretOverlapMillis()));
        Timestamp newSecretExpiresAt = Timestamp.from(now.plusMillis(getClientSecretValidityMillis()));
        List<Map<String, Object>> secrets = getClientRepository().loadSecrets(clientDBId);
        int nextVersion = nextSecretVersion(secrets);

        return tx(new Work<JSONObject>() {
            public JSONObject run() throws Exception {
                for (Map<String, Object> secret : secrets) {
                    if (auth.intValue(secret, "status") == McpKY.SECRET_STATUS_REVOKED) {
                        continue;
                    }
                    JSONObject update = versionedData(secret, "secrets_db_id");
                    auth.putData(update, "status", Integer.valueOf(McpKY.SECRET_STATUS_ROTATED));
                    auth.putData(update, "expires_at", auth.dbTimestamp(oldSecretExpiresAt.toInstant()));
                    AUL.setSysInfoToData(update, new Date(), true, updatedBy);
                    getClientSecretMerge().update(update);
                }

                JSONObject secretData = new JSONObject();
                auth.putData(secretData, "client_secret_hash", newSecretHash);
                auth.putData(secretData, "expires_at", auth.dbTimestamp(newSecretExpiresAt.toInstant()));
                auth.putData(secretData, "status", Integer.valueOf(McpKY.SECRET_STATUS_ACTIVE));
                auth.putData(secretData, "secret_version", Integer.valueOf(nextVersion));
                auth.putData(secretData, "algorithm", getAlgorithm());
                auth.putData(secretData, "client_db_id", Integer.valueOf(clientDBId));
                AUL.setSysInfoToData(secretData, new Date(), false, updatedBy);
                getClientSecretMerge().insert(secretData);

                JSONObject json = new JSONObject();
                json.put("registered_client_db_id", String.valueOf(clientDBId));
                json.put("client_id", auth.stringValue(client, "client_id"));
                json.put("client_secret", newSecret);
                json.put("client_secret_expires_at", auth.iso(newSecretExpiresAt));
                json.put("previous_secret_expires_at", auth.iso(oldSecretExpiresAt));
                json.put("secret_overlap_seconds", auth.toSeconds(getRotatedSecretOverlapMillis()));
                return json;
            }
        });
    }

    protected int nextSecretVersion(List<Map<String, Object>> secrets) {
        int version = 0;
        for (Map<String, Object> secret : secrets) {
            Object current = secret.get("secret_version");
            if (current instanceof Number) {
                version = Math.max(version, ((Number) current).intValue());
            }
        }
        return version + 1;
    }

    public JSONObject versionedData(Map<String, Object> row, String pkName) throws Exception {
        JSONObject data = new JSONObject();
        data.put(pkName, row.get(pkName));
        data.put("d_version", Integer.valueOf(((Number) row.get("d_version")).intValue()));
        return data;
    }

    public <T> T tx(Work<T> work) throws Exception {
        PlatformTransactionManager txManager = (PlatformTransactionManager) AC.DB.getBean("txManager");
        TransactionStatus status = txManager.getTransaction(new DefaultTransactionDefinition());
        try {
            T result = work.run();
            txManager.commit(status);
            return result;
        } catch (Exception e) {
            txManager.rollback(status);
            throw e;
        }
    }

    protected String managedClientId(HttpServletRequest request, JSONObject param) throws Exception {
        Auth auth = auth();
        String authorizedClientId = McpAUL.getAuthorizationClientId(request);
        String clientId = auth.value(param, "client_id");
        if (!auth.hasText(clientId)) {
            return authorizedClientId;
        }
        if (!clientId.equals(authorizedClientId)) {
            throw new Exception(MAC.msg("ERR-010"));
        }
        return clientId;
    }

    protected void applySensitiveResponseHeaders(HttpServletResponse response) {
        if (response != null) {
            response.setHeader("Cache-Control", "no-store");
            response.setHeader("Pragma", "no-cache");
        }
    }

    protected String actor(HttpServletRequest request, JSONObject param) throws Exception {
        return auth().actor(createdByDefault, McpAUL.getAuthorizationClientId(request), param);
    }

    protected String requestSummary(String sid, JSONObject param) {
        StringBuilder summary = new StringBuilder();
        summary.append("sid=").append(sid == null ? "null" : sid);
        appendSummaryValue(summary, param, "grant_type");
        appendSummaryValue(summary, param, "client_id");
        appendSummaryValue(summary, param, "client_db_id");
        appendSummaryValue(summary, param, "registered_client_db_id");
        appendSummaryValue(summary, param, "scope");
        appendSummaryValue(summary, param, "client_name");
        appendSummaryValue(summary, param, "login_id");
        summary.append(",has_client_secret=").append(hasParamText(param, "client_secret"));
        summary.append(",has_access_token=").append(hasParamText(param, "access_token"));
        summary.append(",has_refresh_token=").append(hasParamText(param, "refresh_token"));
        summary.append(",has_password=").append(hasParamText(param, "password"));
        return summary.toString();
    }

    private void appendSummaryValue(StringBuilder summary, JSONObject param, String key) {
        if (summary == null || param == null || key == null || !param.has(key) || param.isNull(key)) {
            return;
        }
        summary.append(',').append(key).append('=').append(String.valueOf(param.opt(key)));
    }

    private boolean hasParamText(JSONObject param, String key) {
        if (param == null || key == null || !param.has(key) || param.isNull(key)) {
            return false;
        }
        return String.valueOf(param.get(key)).trim().length() > 0;
    }

    protected long duration(String value) {
        long seconds = 1L;
        for (String token : value.split("\\*")) {
            String current = token.trim();
            if (current.length() > 0) {
                seconds *= Long.parseLong(current);
            }
        }
        return seconds * 1000L;
    }

    protected List<Map<String, Object>> queryRows(DBQuery query, Object... values) throws Exception {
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

    protected Map<String, Object> firstOrNull(List<Map<String, Object>> rows) {
        return rows == null || rows.isEmpty() ? null : rows.get(0);
    }

    protected Auth auth() {
        return (Auth) AC.sys.getBean(McpKY.AUTH);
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

    public DBQuery getTokenQuery() {
        return tokenQuery;
    }

    public void setTokenQuery(DBQuery tokenQuery) {
        this.tokenQuery = tokenQuery;
    }

    public DBMerge getClientMerge() {
        return clientMerge;
    }

    public void setClientMerge(DBMerge clientMerge) {
        this.clientMerge = clientMerge;
    }

    public DBMerge getClientSecretMerge() {
        return clientSecretMerge;
    }

    public void setClientSecretMerge(DBMerge clientSecretMerge) {
        this.clientSecretMerge = clientSecretMerge;
    }

    public DBMerge getTokenMerge() {
        return tokenMerge;
    }

    public void setTokenMerge(DBMerge tokenMerge) {
        this.tokenMerge = tokenMerge;
    }

    public ClientRepository getClientRepository() {
        return clientRepository;
    }

    public void setClientRepository(ClientRepository clientRepository) {
        this.clientRepository = clientRepository;
    }

    public OAuthAuthorizationService getAuthorizationService() {
        return authorizationService;
    }

    public void setAuthorizationService(OAuthAuthorizationService authorizationService) {
        this.authorizationService = authorizationService;
    }

    public OAuth2AuthorizationConsentService getAuthorizationConsentService() {
        return authorizationConsentService;
    }

    public void setAuthorizationConsentService(OAuth2AuthorizationConsentService authorizationConsentService) {
        this.authorizationConsentService = authorizationConsentService;
    }

    public JwtAccessTokenService getJwtAccessTokenService() {
        Auth currentAuth = auth();
        return currentAuth.getJwtAccessTokenService() != null ? currentAuth.getJwtAccessTokenService() : jwtAccessTokenService;
    }

    public void setJwtAccessTokenService(JwtAccessTokenService jwtAccessTokenService) {
        this.jwtAccessTokenService = jwtAccessTokenService;
    }

    public long getAccessTokenValidityMillis() {
        return accessTokenValidityMillis;
    }

    public void setAccessTokenValidity(String value) {
        this.accessTokenValidityMillis = duration(value);
    }

    public long getRefreshTokenValidityMillis() {
        return refreshTokenValidityMillis;
    }

    public void setRefreshTokenValidity(String value) {
        this.refreshTokenValidityMillis = duration(value);
    }

    public long getClientSecretValidityMillis() {
        return clientSecretValidityMillis;
    }

    public void setClientSecretValidity(String value) {
        this.clientSecretValidityMillis = duration(value);
    }

    public long getRotatedSecretOverlapMillis() {
        return rotatedSecretOverlapMillis;
    }

    public void setRotatedSecretOverlap(String value) {
        this.rotatedSecretOverlapMillis = duration(value);
    }

    public String getCreatedByDefault() {
        return createdByDefault;
    }

    public void setCreatedByDefault(String createdByDefault) {
        this.createdByDefault = createdByDefault;
    }

    public String getClientIdPrefix() {
        return clientIdPrefix;
    }

    public void setClientIdPrefix(String clientIdPrefix) {
        this.clientIdPrefix = clientIdPrefix;
    }

    public String getClientSecretPrefix() {
        return clientSecretPrefix;
    }

    public void setClientSecretPrefix(String clientSecretPrefix) {
        this.clientSecretPrefix = clientSecretPrefix;
    }

    public String getAccessTokenPrefix() {
        return accessTokenPrefix;
    }

    public void setAccessTokenPrefix(String accessTokenPrefix) {
        this.accessTokenPrefix = accessTokenPrefix;
    }

    public String getRefreshTokenPrefix() {
        return refreshTokenPrefix;
    }

    public void setRefreshTokenPrefix(String refreshTokenPrefix) {
        this.refreshTokenPrefix = refreshTokenPrefix;
    }

    public int getRandomTokenBytes() {
        return randomTokenBytes;
    }

    public void setRandomTokenBytes(String randomTokenBytes) {
        this.randomTokenBytes = Integer.parseInt(randomTokenBytes.trim());
    }

    public Logic getBeforeLogic() {
        return this.beforeLogic;
    }

    public void setBeforeLogic(Logic beforeLogic) {
        this.beforeLogic = beforeLogic;
    }

    public Logic getAfterLogic() {
        return this.afterLogic;
    }

    public void setAfterLogic(Logic afterLogic) {
        this.afterLogic = afterLogic;
    }

    public void setAccessTokenValidityMillis(long accessTokenValidityMillis) {
        this.accessTokenValidityMillis = accessTokenValidityMillis;
    }

    public void setRefreshTokenValidityMillis(long refreshTokenValidityMillis) {
        this.refreshTokenValidityMillis = refreshTokenValidityMillis;
    }

    public void setClientSecretValidityMillis(long clientSecretValidityMillis) {
        this.clientSecretValidityMillis = clientSecretValidityMillis;
    }

    public void setRotatedSecretOverlapMillis(long rotatedSecretOverlapMillis) {
        this.rotatedSecretOverlapMillis = rotatedSecretOverlapMillis;
    }

    public String getAlgorithm() {
        return this.algorithm;
    }

    public void setAlgorithm(String algorithm) {
        this.algorithm = algorithm;
    }
}


