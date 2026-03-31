package mcp.service.oauth;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.sql.Timestamp;
import java.time.Instant;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.apache.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;

import mcp.server.McpKY;
import webview.server.ac.PA;
import webview.server.db.DBMerge;
import webview.server.db.DBQuery;
import webview.support.AUL;

/**
 * Manages JWT RSA keys backed by the database.
 * It loads available keys, selects the current signing key,
 * rotates expired keys, and exposes public JWKS data.
 */
public class JwtKeyService {

    private Logger logger = Logger.getLogger(getClass());

    /**
     * Stores the loaded key set together with the currently selected signing key.
     * Keeping them in one object makes signing and JWKS exposure stay consistent.
     */
    private static final class ActiveKeySnapshot {
        private final Map<String, RSAKey> keysByKid;
        private final Map<String, Map<String, Object>> rowsByKid;
        private final RSAKey signingKey;
        private final String signingKeyId;
        private final int signingKeyDBId;
        private final Instant signingExpiresAt;

        /**
         * Creates a new immutable snapshot of available keys and the active signing key.
         */
        private ActiveKeySnapshot(Map<String, RSAKey> keysByKid,
                Map<String, Map<String, Object>> rowsByKid,
                RSAKey signingKey,
                String signingKeyId,
                int signingKeyDBId,
                Instant signingExpiresAt) {
            this.keysByKid = keysByKid;
            this.rowsByKid = rowsByKid;
            this.signingKey = signingKey;
            this.signingKeyId = signingKeyId;
            this.signingKeyDBId = signingKeyDBId;
            this.signingExpiresAt = signingExpiresAt;
        }
    }

    private ActiveKeySnapshot activeKeySnapshot = null;
    private String signingKeyIdPrefix = "oauth-rsa";
    private long signingKeyLifetimeMillis = 1000L * 60L * 60L * 24L * 90L;
    private int keySize = 2048;
    private String createdByDefault = "oauth-system";
    private DBQuery keyQuery = null;
    private DBMerge keyMerge = null;

    /**
     * Returns the RSA key currently used for signing new JWTs.
     */
    public synchronized RSAKey getRsaKey() throws Exception {
        return getSigningKey();
    }

    /**
     * Returns the current signing key and fails when no valid signing key exists.
     */
    public synchronized RSAKey getSigningKey() throws Exception {
        RSAKey signingKey = getActiveKeySnapshot().signingKey;
        if (signingKey == null) {
            throw new IllegalStateException("No active signing JWT key is available.");
        }
        return signingKey;
    }

    /**
     * Builds the public JWKS document from all currently available keys.
     */
    public JSONObject publicJwks() throws Exception {
        ActiveKeySnapshot snapshot = getActiveKeySnapshot();
        JSONArray keys = new JSONArray();
        Set<String> seen = new LinkedHashSet<String>();
        for (RSAKey rsaKey : snapshot.keysByKid.values()) {
            if (rsaKey == null || !seen.add(rsaKey.getKeyID())) {
                continue;
            }
            keys.put(new JSONObject(rsaKey.toPublicJWK().toJSONObject()));
        }
        JSONObject jwks = new JSONObject();
        jwks.put("keys", keys);
        return jwks;
    }

    /**
     * Finds a key by JWT kid and reloads the in-memory snapshot once if needed.
     */
    public synchronized RSAKey getKeyByJwtKeyId(String jwtKeyId) throws Exception {
        String normalizedJwtKeyId = requireJwtKeyId(jwtKeyId);
        ActiveKeySnapshot snapshot = getActiveKeySnapshot();
        RSAKey rsaKey = snapshot.keysByKid.get(normalizedJwtKeyId);
        if (rsaKey == null) {
            reloadActiveKeys();
            snapshot = getActiveKeySnapshot();
            rsaKey = snapshot.keysByKid.get(normalizedJwtKeyId);
        }
        if (rsaKey == null) {
            throw new IllegalStateException("No available JWT key found for kid: " + jwtKeyId);
        }
        return rsaKey;
    }

    /**
     * Returns the database primary key for the key identified by the given kid.
     */
    public synchronized int getManagedKeyId(String jwtKeyId) throws Exception {
        return getKeyDBId(jwtKeyId);
    }

    /**
     * Returns the database primary key for the key identified by the given kid.
     */
    public synchronized int getKeyDBId(String jwtKeyId) throws Exception {
        Map<String, Object> row = getKeyRowByJwtKeyId(jwtKeyId);
        return intValue(row, "key_db_id");
    }

    /**
     * Returns the database row for the key identified by the given kid.
     */
    public synchronized Map<String, Object> getKeyRowByJwtKeyId(String jwtKeyId) throws Exception {
        String normalizedJwtKeyId = requireJwtKeyId(jwtKeyId);
        ActiveKeySnapshot snapshot = getActiveKeySnapshot();
        Map<String, Object> row = snapshot.rowsByKid.get(normalizedJwtKeyId);
        if (row == null) {
            reloadActiveKeys();
            snapshot = getActiveKeySnapshot();
            row = snapshot.rowsByKid.get(normalizedJwtKeyId);
        }
        if (row == null) {
            throw new IllegalStateException("No available JWT key row found for kid: " + jwtKeyId);
        }
        return row;
    }

    /**
     * Returns the current key snapshot and refreshes it when empty or expired.
     */
    private synchronized ActiveKeySnapshot getActiveKeySnapshot() throws Exception {
        if (activeKeySnapshot == null
                || activeKeySnapshot.keysByKid.isEmpty()
                || isSigningKeyExpired(activeKeySnapshot.signingExpiresAt, Instant.now())) {
            reloadActiveKeys();
        }
        return activeKeySnapshot;
    }

    /**
     * Reloads keys from the database and ensures a valid signing key is available.
     */
    private synchronized void reloadActiveKeys() throws Exception {
        logger.info("Reloading JWT keys from database.");
        List<Map<String, Object>> rows = queryRows();
        if (rows == null || rows.isEmpty()) {
            logger.warn("No JWT keys found. Creating initial signing key.");
            createKeyRow();
            rows = queryRows();
        }
        if (rows == null || rows.isEmpty()) {
            throw new IllegalStateException("No JWT keys found.");
        }

        Instant now = Instant.now();
        if (normalizeKeyStatuses(rows, now)) {
            logger.info("Normalized JWT key statuses and reloaded rows.");
            rows = queryRows();
        }
        ActiveKeySnapshot snapshot = buildActiveKeySnapshot(rows, now);
        if (snapshot == null) {
            createKeyRow();
            rows = queryRows();
            if (rows == null || rows.isEmpty()) {
                throw new IllegalStateException("No JWT keys found after rotation.");
            }
            if (normalizeKeyStatuses(rows, Instant.now())) {
                rows = queryRows();
            }
            snapshot = buildActiveKeySnapshot(rows, Instant.now());
        }
        if (snapshot == null) {
            throw new IllegalStateException("No valid signing JWT key is available.");
        }

        activeKeySnapshot = snapshot;
        logger.info("Active JWT signing key selected kid=" + snapshot.signingKeyId
                + " keyDBId=" + snapshot.signingKeyDBId
                + " expiresAt=" + snapshot.signingExpiresAt
                + " availableKeys=" + snapshot.keysByKid.size());
    }

    /**
     * Builds a snapshot from database rows and picks the key used for signing.
     */
    private ActiveKeySnapshot buildActiveKeySnapshot(List<Map<String, Object>> rows, Instant now) throws Exception {
        Map<String, RSAKey> keysByKid = new LinkedHashMap<String, RSAKey>();
        Map<String, Map<String, Object>> rowsByKid = new LinkedHashMap<String, Map<String, Object>>();

        RSAKey selectedSigningKey = null;
        String selectedSigningKeyId = null;
        Integer selectedSigningKeyDBId = null;
        Instant selectedSigningExpiresAt = null;
        for (Map<String, Object> row : rows) {
            int status = intValue(row, "status");
            if (!isAvailableJwtKeyStatus(status)) {
                continue;
            }
            RSAKey rsaKey = RSAKey.parse(stringValue(row, "jwt_key_json"));
            String jwtKeyId = stringValue(row, "jwt_key_id");
            keysByKid.put(jwtKeyId, rsaKey);
            rowsByKid.put(jwtKeyId, row);
            Instant expiresAt = resolveKeyExpiresAt(row);
            if (selectedSigningKey == null
                    && status == McpKY.JWT_KEY_STATUS_ACTIVE
                    && !isSigningKeyExpired(expiresAt, now)) {
                selectedSigningKey = rsaKey;
                selectedSigningKeyId = jwtKeyId;
                selectedSigningKeyDBId = Integer.valueOf(intValue(row, "key_db_id"));
                selectedSigningExpiresAt = expiresAt;
            }
        }

        if (selectedSigningKey == null || selectedSigningKeyDBId == null) {
            return null;
        }

        return new ActiveKeySnapshot(
                keysByKid,
                rowsByKid,
                selectedSigningKey,
                selectedSigningKeyId,
                selectedSigningKeyDBId.intValue(),
                selectedSigningExpiresAt);
    }

    /**
     * Generates and persists a new ACTIVE key row.
     */
    private Map<String, Object> createKeyRow() throws Exception {
        RSAKey generated = generateKey(buildSigningKeyId());
        Instant expiresAt = Instant.now().plusMillis(signingKeyLifetimeMillis);
        JSONObject data = new JSONObject();
        data.put("jwt_key_id", generated.getKeyID());
        data.put("jwt_key_json", generated.toJSONString());
        data.put("status", Integer.valueOf(McpKY.JWT_KEY_STATUS_ACTIVE));
        data.put("expires_at", dbTimestamp(expiresAt));
        AUL.setSysInfoToData(data, new Date(), false, createdByDefault);
        keyMerge.insert(data);
        Map<String, Object> row = firstOrNull(queryRows("jwt_key_id", generated.getKeyID(), "status", Integer.valueOf(McpKY.JWT_KEY_STATUS_ACTIVE)));
        if (row == null) {
            throw new IllegalStateException("Failed to persist JWT key.");
        }
        logger.info("Created JWT signing key kid=" + generated.getKeyID()
                + " keyDBId=" + intValue(row, "key_db_id")
                + " expiresAt=" + expiresAt);
        return row;
    }

    /**
     * Generates a new RSA key pair and wraps it as a Nimbus RSAKey.
     */
    private RSAKey generateKey(String keyId) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(keySize);
        KeyPair keyPair = generator.generateKeyPair();
        return new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                .privateKey((RSAPrivateKey) keyPair.getPrivate())
                .keyUse(KeyUse.SIGNATURE)
                .algorithm(JWSAlgorithm.RS256)
                .keyID(keyId)
                .build();
    }

    /**
     * Loads JWT key rows from the database using the provided field filters.
     */
    private List<Map<String, Object>> queryRows(Object... values) throws Exception {
        if (keyQuery == null) {
            throw new IllegalStateException("keyQuery is required.");
        }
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
        return keyQuery.loadFromDB(param);
    }

    /**
     * Returns the first row from a result list, or null when the list is empty.
     */
    private Map<String, Object> firstOrNull(List<Map<String, Object>> rows) {
        return rows == null || rows.isEmpty() ? null : rows.get(0);
    }

    /**
     * Reads a string field from a row map.
     */
    private String stringValue(Map<String, Object> row, String key) {
        Object value = row.get(key);
        return value == null ? null : String.valueOf(value);
    }

    /**
     * Converts database values into a Timestamp representation.
     */
    private Timestamp timestampValue(Object value) {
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

    /**
     * Reads a timestamp field from a row and converts it to Instant.
     */
    private Instant instantValue(Map<String, Object> row, String key) {
        Timestamp timestamp = timestampValue(row.get(key));
        return timestamp == null ? null : timestamp.toInstant();
    }

    /**
     * Resolves the key expiration time, falling back to created time plus lifetime.
     */
    private Instant resolveKeyExpiresAt(Map<String, Object> row) {
        Instant expiresAt = instantValue(row, "expires_at");
        if (expiresAt != null) {
            return expiresAt;
        }
        Instant createdAt = instantValue(row, "created");
        return createdAt == null ? null : createdAt.plusMillis(signingKeyLifetimeMillis);
    }

    /**
     * Normalizes statuses so only the current unexpired signing key stays ACTIVE.
     */
    private boolean normalizeKeyStatuses(List<Map<String, Object>> rows, Instant now) throws Exception {
        Map<String, Object> currentSigningRow = findCurrentSigningRow(rows, now);
        Integer currentSigningKeyDBId = currentSigningRow == null ? null : Integer.valueOf(intValue(currentSigningRow, "key_db_id"));
        boolean changed = false;
        for (Map<String, Object> row : rows) {
            int status = intValue(row, "status");
            if (status != McpKY.JWT_KEY_STATUS_ACTIVE) {
                continue;
            }
            int keyDBId = intValue(row, "key_db_id");
            boolean keepActive = currentSigningKeyDBId != null
                    && keyDBId == currentSigningKeyDBId.intValue()
                    && !isSigningKeyExpired(resolveKeyExpiresAt(row), now);
            if (!keepActive) {
                changed = updateKeyStatus(row, McpKY.JWT_KEY_STATUS_ROTATED) || changed;
            }
        }
        return changed;
    }

    /**
     * Finds the first ACTIVE row that is still valid for signing.
     */
    private Map<String, Object> findCurrentSigningRow(List<Map<String, Object>> rows, Instant now) {
        for (Map<String, Object> row : rows) {
            if (intValue(row, "status") != McpKY.JWT_KEY_STATUS_ACTIVE) {
                continue;
            }
            if (!isSigningKeyExpired(resolveKeyExpiresAt(row), now)) {
                return row;
            }
        }
        return null;
    }

    /**
     * Returns the public key for the current signing key.
     */
    public RSAPublicKey getPublicKey() throws Exception {
        return getSigningKey().toRSAPublicKey();
    }

    /**
     * Returns the public key for the key identified by the given kid.
     */
    public synchronized RSAPublicKey getPublicKey(String jwtKeyId) throws Exception {
        return getKeyByJwtKeyId(jwtKeyId).toRSAPublicKey();
    }

    /**
     * Returns the private key for the current signing key.
     */
    public RSAPrivateKey getPrivateKey() throws Exception {
        return getSigningKey().toRSAPrivateKey();
    }

    /**
     * Compatibility alias for the current signing kid.
     */
    public String getKeyId() throws Exception {
        return getSigningKeyId();
    }

    /**
     * Returns the kid of the current signing key.
     */
    public String getSigningKeyId() throws Exception {
        return getActiveKeySnapshot().signingKeyId;
    }

    /**
     * Compatibility alias for the current signing key database id.
     */
    public int getManagedKeyId() throws Exception {
        return getSigningKeyDBId();
    }

    /**
     * Returns the database id of the current signing key.
     */
    public int getSigningKeyDBId() throws Exception {
        return getActiveKeySnapshot().signingKeyDBId;
    }

    /**
     * Returns the algorithm configured on the current signing key.
     */
    public Algorithm getAlgorithm() throws Exception {
        return getSigningKey().getAlgorithm();
    }

    /**
     * Reads an integer field from a row map.
     */
    private int intValue(Map<String, Object> row, String key) {
        return ((Number) row.get(key)).intValue();
    }

    /**
     * Returns true when the status should stay available for JWKS and verification.
     */
    private boolean isAvailableJwtKeyStatus(int status) {
        return status == McpKY.JWT_KEY_STATUS_ACTIVE || status == McpKY.JWT_KEY_STATUS_ROTATED;
    }

    /**
     * Returns true when a signing key is missing or no longer valid for new tokens.
     */
    private boolean isSigningKeyExpired(Instant expiresAt, Instant now) {
        if (expiresAt == null) {
            return true;
        }
        return !expiresAt.isAfter(now);
    }

    /**
     * Updates the stored status of a key row using optimistic locking fields.
     */
    private boolean updateKeyStatus(Map<String, Object> row, int status) throws Exception {
        if (intValue(row, "status") == status) {
            return false;
        }
        JSONObject data = versionedData(row, "key_db_id");
        data.put("status", Integer.valueOf(status));
        AUL.setSysInfoToData(data, new Date(), true, createdByDefault);
        keyMerge.update(data);
        logger.info("Updated JWT key status kid=" + stringValue(row, "jwt_key_id")
                + " keyDBId=" + intValue(row, "key_db_id")
                + " status=" + status);
        return true;
    }

    /**
     * Builds a unique kid for a newly generated signing key.
     */
    private String buildSigningKeyId() {
        String prefix = hasText(signingKeyIdPrefix) ? signingKeyIdPrefix.trim() : "oauth-rsa";
        String suffix = UUID.randomUUID().toString().replace("-", "");
        return prefix + "-" + Instant.now().toEpochMilli() + "-" + suffix.substring(0, 8);
    }

    /**
     * Formats an Instant into the timestamp string expected by the database layer.
     */
    private String dbTimestamp(Instant instant) {
        return new SimpleDateFormat("yyyy/MM/dd HH:mm:ss.SSS").format(Date.from(instant));
    }

    /**
     * Converts a simple multiplied seconds expression into milliseconds.
     */
    private long duration(String value) {
        long seconds = 1L;
        for (String token : value.split("\\*")) {
            String current = token.trim();
            if (current.length() > 0) {
                seconds *= Long.parseLong(current);
            }
        }
        return seconds * 1000L;
    }

    /**
     * Validates and normalizes a JWT kid input value.
     */
    private String requireJwtKeyId(String jwtKeyId) {
        if (!hasText(jwtKeyId)) {
            throw new IllegalArgumentException("JWT key id is required.");
        }
        return jwtKeyId.trim();
    }

    /**
     * Returns true when the given string contains non-whitespace characters.
     */
    private boolean hasText(String value) {
        return value != null && value.trim().length() > 0;
    }

    /**
     * Extracts primary key and version fields needed for optimistic DB updates.
     */
    private JSONObject versionedData(Map<String, Object> row, String pkName) throws Exception {
        JSONObject data = new JSONObject();
        data.put(pkName, row.get(pkName));
        data.put("d_version", Integer.valueOf(((Number) row.get("d_version")).intValue()));
        return data;
    }

    /**
     * Compatibility alias for the configured key id prefix.
     */
    public String getConfiguredKeyId() {
        return getSigningKeyIdPrefix();
    }

    /**
     * Compatibility alias for the configured key id prefix.
     */
    public String getConfiguredKeyIdPrefix() {
        return getSigningKeyIdPrefix();
    }

    /**
     * Compatibility alias kept for older callers.
     */
    public String getPreferredSigningKeyId() {
        return getSigningKeyIdPrefix();
    }

    /**
     * Returns the prefix used when generating new key ids.
     */
    public String getSigningKeyIdPrefix() {
        return signingKeyIdPrefix;
    }

    /**
     * Compatibility setter that updates the key id prefix.
     */
    public void setKeyId(String keyId) {
        setSigningKeyIdPrefix(keyId);
    }

    /**
     * Compatibility setter kept for older configuration names.
     */
    public void setPreferredSigningKeyId(String preferredSigningKeyId) {
        setSigningKeyIdPrefix(preferredSigningKeyId);
    }

    /**
     * Sets the prefix used when generating new key ids.
     */
    public void setSigningKeyIdPrefix(String signingKeyIdPrefix) {
        this.signingKeyIdPrefix = signingKeyIdPrefix;
    }

    /**
     * Returns the configured signing key lifetime in milliseconds.
     */
    public long getSigningKeyLifetimeMillis() {
        return signingKeyLifetimeMillis;
    }

    /**
     * Parses and sets the signing key lifetime from a seconds expression.
     */
    public void setSigningKeyLifetime(String signingKeyLifetime) {
        this.signingKeyLifetimeMillis = duration(signingKeyLifetime);
    }

    /**
     * Sets the signing key lifetime directly in milliseconds.
     */
    public void setSigningKeyLifetimeMillis(long signingKeyLifetimeMillis) {
        this.signingKeyLifetimeMillis = signingKeyLifetimeMillis;
    }

    /**
     * Returns the RSA key size used for generated keys.
     */
    public int getKeySize() {
        return keySize;
    }

    /**
     * Parses and sets the RSA key size used for generated keys.
     */
    public void setKeySize(String keySize) {
        this.keySize = Integer.parseInt(keySize.trim());
    }

    /**
     * Returns the default createdBy value used when persisting rows.
     */
    public String getCreatedByDefault() {
        return createdByDefault;
    }

    /**
     * Sets the default createdBy value used when persisting rows.
     */
    public void setCreatedByDefault(String createdByDefault) {
        this.createdByDefault = createdByDefault;
    }

    /**
     * Returns the query object used to load JWT key rows.
     */
    public DBQuery getKeyQuery() {
        return keyQuery;
    }

    /**
     * Sets the query object used to load JWT key rows.
     */
    public void setKeyQuery(DBQuery keyQuery) {
        this.keyQuery = keyQuery;
    }

    /**
     * Returns the merge object used to insert and update JWT key rows.
     */
    public DBMerge getKeyMerge() {
        return keyMerge;
    }

    /**
     * Sets the merge object used to insert and update JWT key rows.
     */
    public void setKeyMerge(DBMerge keyMerge) {
        this.keyMerge = keyMerge;
    }
}
