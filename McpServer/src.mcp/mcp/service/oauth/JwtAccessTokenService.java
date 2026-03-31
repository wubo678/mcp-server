package mcp.service.oauth;

import java.time.Instant;
import java.util.Collections;
import java.util.Date;
import java.util.List;

import org.apache.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

/**
 * Issues and validates JWT access tokens.
 * This service delegates key lookup to JwtKeyService and applies
 * issuer, audience, signature, and time-based checks.
 */
public class JwtAccessTokenService {

    private Logger logger = Logger.getLogger(getClass());
    
    /**
     * Wraps the serialized JWT together with identifiers needed by the database layer.
     */
    public static class SignedAccessToken {
        private final String tokenValue;
        private final String jwtId;
        private final int signingKeyDBId;

        /**
         * Creates a token result that keeps both the JWT string and its signing key id.
         */
        public SignedAccessToken(String tokenValue, String jwtId, int signingKeyDBId) {
            this.tokenValue = tokenValue;
            this.jwtId = jwtId;
            this.signingKeyDBId = signingKeyDBId;
        }

        /**
         * Returns the serialized JWT access token value.
         */
        public String getTokenValue() {
            return tokenValue;
        }

        /**
         * Returns the JWT ID claim value.
         */
        public String getJwtId() {
            return jwtId;
        }

        /**
         * Returns the database id of the key used to sign this token.
         */
        public int getSigningKeyDBId() {
            return signingKeyDBId;
        }

        /**
         * Compatibility alias for the signing key database id.
         */
        public int getManagedKeyId() {
            return getSigningKeyDBId();
        }
    }

    private JwtKeyService jwtKeyService = null;
    private String issuer = "http://localhost:7170/oauth";
    private String audience = "http://localhost:7170/mcp";
    private long allowedClockSkewSeconds = 60L;

    /**
     * Builds and signs a JWT access token for the given client and scope.
     */
    public SignedAccessToken issueToken(String clientId, int clientDBId, String scope, Instant issuedAt, Instant expiresAt) throws Exception {
        String jwtId = java.util.UUID.randomUUID().toString();
        int signingKeyDBId = jwtKeyService.getSigningKeyDBId();
        String signingKeyId = jwtKeyService.getSigningKeyId();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject(clientId)
                .audience(Collections.singletonList(audience))
                .issueTime(Date.from(issuedAt))
                .expirationTime(Date.from(expiresAt))
                .jwtID(jwtId)
                .claim("scope", scope)
                .claim("client_id", clientId)
                .claim("client_db_id", Integer.valueOf(clientDBId))
                .build();

        SignedJWT signedJwt = new SignedJWT(
                new JWSHeader.Builder(JWSAlgorithm.RS256)
                        .type(JOSEObjectType.JWT)
                        .keyID(signingKeyId)
                        .build(),
                claims);
        signedJwt.sign(new RSASSASigner(jwtKeyService.getPrivateKey()));
        logger.info("Issued JWT access token clientId=" + clientId
                + " clientDBId=" + clientDBId
                + " kid=" + signingKeyId
                + " keyDBId=" + signingKeyDBId
                + " expiresAt=" + expiresAt);
        return new SignedAccessToken(signedJwt.serialize(), jwtId, signingKeyDBId);
    }

    /**
     * Validates a JWT by checking its signature, issuer, audience, and time claims.
     */
    public JWTClaimsSet validate(String token) throws Exception {
        SignedJWT signedJwt = SignedJWT.parse(token);
        if (!JWSAlgorithm.RS256.equals(signedJwt.getHeader().getAlgorithm())) {
            throw new Exception("Unsupported JWT algorithm.");
        }
        String jwtKeyId = signedJwt.getHeader().getKeyID();
        if (jwtKeyId == null || jwtKeyId.trim().length() == 0) {
            throw new Exception("Missing JWT kid.");
        }
        if (!signedJwt.verify(new RSASSAVerifier(jwtKeyService.getPublicKey(jwtKeyId)))) {
            throw new Exception("Invalid JWT signature.");
        }

        JWTClaimsSet claims = signedJwt.getJWTClaimsSet();
        Instant now = Instant.now();
        Instant skewLowerBound = now.minusSeconds(allowedClockSkewSeconds);
        Instant skewUpperBound = now.plusSeconds(allowedClockSkewSeconds);

        if (claims.getIssuer() == null || !claims.getIssuer().equals(issuer)) {
            throw new Exception("Invalid JWT issuer.");
        }
        List<String> audiences = claims.getAudience();
        if (audience != null && audience.trim().length() > 0 && (audiences == null || !audiences.contains(audience))) {
            throw new Exception("Invalid JWT audience.");
        }
        if (claims.getExpirationTime() == null || !claims.getExpirationTime().toInstant().isAfter(skewLowerBound)) {
            throw new Exception("JWT expired.");
        }
        if (claims.getIssueTime() != null && claims.getIssueTime().toInstant().isAfter(skewUpperBound)) {
            throw new Exception("Invalid JWT issue time.");
        }
        if (claims.getJWTID() == null || claims.getJWTID().trim().length() == 0) {
            throw new Exception("Missing JWT ID.");
        }
        if (claims.getStringClaim("client_id") == null || claims.getStringClaim("client_id").trim().length() == 0) {
            throw new Exception("Missing JWT client_id.");
        }
        if (claims.getClaim("client_db_id") == null) {
            throw new Exception("Missing JWT client_db_id.");
        }
        return claims;
    }

    /**
     * Returns the public JWKS document for the currently available JWT keys.
     */
    public JSONObject publicJwks() throws Exception {
        JSONObject jwks = jwtKeyService.publicJwks();
        JSONArray keys = jwks.optJSONArray("keys");
        logger.info("Built JWKS payload keys=" + (keys == null ? 0 : keys.length()));
        return jwks;
    }

    /**
     * Compatibility alias for the current signing key database id.
     */
    public int getManagedKeyId() throws Exception {
        return getSigningKeyDBId();
    }

    /**
     * Returns the database id of the key currently used to sign new tokens.
     */
    public int getSigningKeyDBId() throws Exception {
        return jwtKeyService.getSigningKeyDBId();
    }

    /**
     * Returns the kid of the key currently used to sign new tokens.
     */
    public String getSigningKeyId() throws Exception {
        return jwtKeyService.getSigningKeyId();
    }

    /**
     * Returns the key service used for signing and verification key lookup.
     */
    public JwtKeyService getJwtKeyService() {
        return jwtKeyService;
    }

    /**
     * Sets the key service used for signing and verification key lookup.
     */
    public void setJwtKeyService(JwtKeyService jwtKeyService) {
        this.jwtKeyService = jwtKeyService;
    }

    /**
     * Returns the configured issuer claim value.
     */
    public String getIssuer() {
        return issuer;
    }

    /**
     * Sets the issuer claim value used during issue and validation.
     */
    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    /**
     * Returns the configured audience claim value.
     */
    public String getAudience() {
        return audience;
    }

    /**
     * Sets the audience claim value used during issue and validation.
     */
    public void setAudience(String audience) {
        this.audience = audience;
    }

    /**
     * Returns the allowed clock skew in seconds used during validation.
     */
    public long getAllowedClockSkewSeconds() {
        return allowedClockSkewSeconds;
    }

    /**
     * Parses and sets the allowed clock skew in seconds.
     */
    public void setAllowedClockSkewSeconds(String allowedClockSkewSeconds) {
        this.allowedClockSkewSeconds = Long.parseLong(allowedClockSkewSeconds.trim());
    }
}
