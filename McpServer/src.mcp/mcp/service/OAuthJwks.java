package mcp.service;

import org.apache.log4j.Logger;
import org.json.JSONObject;

import mcp.server.IService;
import mcp.service.oauth.JwtAccessTokenService;
/**
 * Service entry point that exposes the public JWKS payload for OAuth clients.
 */
public class OAuthJwks implements IService {

    private Logger logger = Logger.getLogger(getClass());

    private JwtAccessTokenService jwtAccessTokenService = null;

    /**
     * Returns the public JWKS document for the current JWT key set.
     */
    public JSONObject doIt(JSONObject arg, Object... objs) throws Exception {
        logger.info("OAuth request sid=oauth-jwks");
        JSONObject jwks = jwtAccessTokenService.publicJwks();
        org.json.JSONArray keys = jwks.optJSONArray("keys");
        logger.info("Served JWKS keys=" + (keys == null ? 0 : keys.length()));
        return jwks;
    }

    /**
     * Returns the JWT access token service used to build the JWKS response.
     */
    public JwtAccessTokenService getJwtAccessTokenService() {
        return jwtAccessTokenService;
    }

    /**
     * Sets the JWT access token service used to build the JWKS response.
     */
    public void setJwtAccessTokenService(JwtAccessTokenService jwtAccessTokenService) {
        this.jwtAccessTokenService = jwtAccessTokenService;
    }
}
